import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react'
import {
  Card,
  Row,
  Col,
  Statistic,
  Table,
  Tag,
  Button,
  Space,
  Typography,
  Progress,
  Timeline,
  Spin,
  Empty,
  Modal,
  Descriptions,
  Steps,
  Tabs,
  Tooltip
} from 'antd'
import {
  PlayCircleOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  ClockCircleOutlined,
  FireOutlined,
  ThunderboltOutlined,
  RocketOutlined,
  DatabaseOutlined,
  ReloadOutlined,
  EyeOutlined,
  BugOutlined,
  BarChartOutlined,
  LineChartOutlined,
  DeploymentUnitOutlined,
  FileTextOutlined,
  SafetyOutlined,
  RadarChartOutlined,
  SafetyCertificateOutlined
} from '@ant-design/icons'
import {
  getTaskDashboardSummary,
  getLatestPipelineTasks,
  getRunningPipelineTasks,
  getPipelineTaskDetail,
  getPkgMonitorDashboardSummary,
  getLatestPkgMonitorTasks,
  getRunningPkgMonitorTasks,
  getPkgMonitorTaskDetail,
  getSkillMonitorDashboardSummary,
  getLatestSkillMonitorTasks,
  getRunningSkillMonitorTasks,
  getSkillMonitorTaskDetail,
  getVulnDashboardSummary,
  getLatestVulnTasks,
  getRunningVulnTasks
} from '../services/api'
import './PipelineMonitor.css'

const { Title, Text } = Typography
const { TabPane } = Tabs

const stageStatusBadge = {
  wait: { color: 'default', text: 'Pending' },
  process: { color: 'processing', text: 'In Progress' },
  finish: { color: 'success', text: 'Completed' },
  error: { color: 'error', text: 'Error' }
}

const formatNumber = (value) =>
  new Intl.NumberFormat('en-US').format(Number.isFinite(value) ? value : 0)

const PipelineMonitor = () => {
  const [activeTab, setActiveTab] = useState('intelliradar')
  
  // IntelliRadar state
  const [intelliradarDashboard, setIntelliradarDashboard] = useState(null)
  const [intelliradarLatestTasks, setIntelliradarLatestTasks] = useState([])
  const [intelliradarRunningTasks, setIntelliradarRunningTasks] = useState([])
  const [intelliradarLoading, setIntelliradarLoading] = useState(true)
  
  // PyGuard Monitor state
  const [monitorDashboard, setMonitorDashboard] = useState(null)
  const [monitorLatestTasks, setMonitorLatestTasks] = useState([])
  const [monitorRunningTasks, setMonitorRunningTasks] = useState([])
  const [monitorLoading, setMonitorLoading] = useState(true)
  
  // SkillGuard Monitor state
  const [skillguardDashboard, setSkillguardDashboard] = useState(null)
  const [skillguardLatestTasks, setSkillguardLatestTasks] = useState([])
  const [skillguardRunningTasks, setSkillguardRunningTasks] = useState([])
  const [skillguardLoading, setSkillguardLoading] = useState(true)

  // Vulnerability pipeline (OSV + Snyk) state
  const [vulnDashboard, setVulnDashboard] = useState(null)
  const [vulnLatestTasks, setVulnLatestTasks] = useState([])
  const [vulnRunningTasks, setVulnRunningTasks] = useState([])
  const [vulnLoading, setVulnLoading] = useState(true)

  // Common state
  const [detailModalVisible, setDetailModalVisible] = useState(false)
  const [selectedTask, setSelectedTask] = useState(null)
  const [activeStage, setActiveStage] = useState(0)
  const [stagePinned, setStagePinned] = useState(false)

  const intelliradarStages = useMemo(
    () => [
      {
        key: 'crawl',
        title: 'Source Discovery',
        description:
          'Collect fresh intelligence leads from every configured source',
        icon: <BugOutlined />
      },
      {
        key: 'analysis',
        title: 'Content Analysis',
        description:
          'LLM-driven extraction verifies indicators and attack context',
        icon: <ThunderboltOutlined />
      },
      {
        key: 'merge',
        title: 'Intelligence Merge',
        description:
          'Deduplicate, score confidence, and consolidate threat packages',
        icon: <DatabaseOutlined />
      },
      {
        key: 'publish',
        title: 'Publish & Monitor',
        description:
          'Persist to the database and watch the pipeline health over time',
        icon: <RocketOutlined />
      }
    ],
    []
  )

  const monitorStages = useMemo(
    () => [
      {
        key: 'rss',
        title: 'RSS Feed Collection',
        description:
          'Monitor PyPI RSS feed for new package releases',
        icon: <RadarChartOutlined />
      },
      {
        key: 'detection',
        title: 'Package Detection',
        description:
          'Run multi-tool cascade detection on each package',
        icon: <SafetyOutlined />
      },
      {
        key: 'analysis',
        title: 'Result Analysis',
        description:
          'Aggregate results from all detection tools',
        icon: <BarChartOutlined />
      },
      {
        key: 'storage',
        title: 'Storage & Alert',
        description:
          'Store results and send alerts for malicious packages',
        icon: <DatabaseOutlined />
      }
    ],
    []
  )

  useEffect(() => {
    fetchIntelliradarData()
    fetchMonitorData()
    fetchSkillguardData()
    fetchVulnData()
  }, [])

  useEffect(() => {
    const poll = () => {
      if (document.hidden) return
      if (activeTab === 'intelliradar') {
        fetchIntelliradarRunningTasks()
      } else if (activeTab === 'monitor') {
        fetchMonitorRunningTasks()
      } else if (activeTab === 'skillguard') {
        fetchSkillguardRunningTasks()
      } else if (activeTab === 'vuln') {
        fetchVulnRunningTasks()
      }
    }

    const interval = setInterval(poll, 15000)
    return () => clearInterval(interval)
  }, [activeTab])

  useEffect(() => {
    if (activeTab === 'intelliradar' && intelliradarRunningTasks.length > 0) {
      fetchIntelliradarDashboard()
      fetchIntelliradarLatestTasks()
    } else if (activeTab === 'monitor' && monitorRunningTasks.length > 0) {
      fetchMonitorDashboard()
      fetchMonitorLatestTasks()
    } else if (activeTab === 'skillguard' && skillguardRunningTasks.length > 0) {
      fetchSkillguardDashboard()
      fetchSkillguardLatestTasks()
    }
  }, [intelliradarRunningTasks.length, monitorRunningTasks.length, skillguardRunningTasks.length, activeTab])

  // IntelliRadar data fetching (parallel)
  const fetchIntelliradarData = async () => {
    await Promise.all([
      fetchIntelliradarDashboard(),
      fetchIntelliradarLatestTasks(),
      fetchIntelliradarRunningTasks()
    ])
    setIntelliradarLoading(false)
  }

  const fetchIntelliradarDashboard = async () => {
    try {
      const response = await getTaskDashboardSummary()
      setIntelliradarDashboard(response.data)
    } catch (error) {
      console.error('Failed to fetch IntelliRadar dashboard:', error)
    }
  }

  const fetchIntelliradarLatestTasks = async () => {
    try {
      const response = await getLatestPipelineTasks(10)
      setIntelliradarLatestTasks(response.data)
    } catch (error) {
      console.error('Failed to fetch IntelliRadar tasks:', error)
    }
  }

  const fetchIntelliradarRunningTasks = async () => {
    try {
      const response = await getRunningPipelineTasks()
      setIntelliradarRunningTasks(response.data)
    } catch (error) {
      console.error('Failed to fetch IntelliRadar running tasks:', error)
    }
  }

  // PyGuard Monitor data fetching (parallel)
  const fetchMonitorData = async () => {
    await Promise.all([
      fetchMonitorDashboard(),
      fetchMonitorLatestTasks(),
      fetchMonitorRunningTasks()
    ])
    setMonitorLoading(false)
  }

  const fetchMonitorDashboard = async () => {
    try {
      const response = await getPkgMonitorDashboardSummary()
      setMonitorDashboard(response.data)
    } catch (error) {
      console.error('Failed to fetch Monitor dashboard:', error)
    }
  }

  const fetchMonitorLatestTasks = async () => {
    try {
      const response = await getLatestPkgMonitorTasks(10)
      setMonitorLatestTasks(response.data)
    } catch (error) {
      console.error('Failed to fetch Monitor tasks:', error)
    }
  }

  const fetchMonitorRunningTasks = async () => {
    try {
      const response = await getRunningPkgMonitorTasks()
      setMonitorRunningTasks(response.data)
    } catch (error) {
      console.error('Failed to fetch Monitor running tasks:', error)
    }
  }

  // SkillGuard data fetching (parallel)
  const fetchSkillguardData = async () => {
    await Promise.all([
      fetchSkillguardDashboard(),
      fetchSkillguardLatestTasks(),
      fetchSkillguardRunningTasks()
    ])
    setSkillguardLoading(false)
  }

  const fetchSkillguardDashboard = async () => {
    try {
      const response = await getSkillMonitorDashboardSummary()
      setSkillguardDashboard(response.data)
    } catch (error) {
      console.error('Failed to fetch SkillGuard dashboard:', error)
    }
  }

  const fetchSkillguardLatestTasks = async () => {
    try {
      const response = await getLatestSkillMonitorTasks(10)
      setSkillguardLatestTasks(response.data)
    } catch (error) {
      console.error('Failed to fetch SkillGuard tasks:', error)
    }
  }

  const fetchSkillguardRunningTasks = async () => {
    try {
      const response = await getRunningSkillMonitorTasks()
      setSkillguardRunningTasks(response.data)
    } catch (error) {
      console.error('Failed to fetch SkillGuard running tasks:', error)
    }
  }

  const showSkillguardTaskDetail = async (taskId) => {
    try {
      const response = await getSkillMonitorTaskDetail(taskId)
      setSelectedTask({ ...response.data, type: 'skillguard' })
      setDetailModalVisible(true)
    } catch (error) {
      console.error('Failed to fetch task detail:', error)
    }
  }

  const showIntelliradarTaskDetail = async (taskId) => {
    try {
      const response = await getPipelineTaskDetail(taskId)
      setSelectedTask({ ...response.data, type: 'intelliradar' })
      setDetailModalVisible(true)
    } catch (error) {
      console.error('Failed to fetch task detail:', error)
    }
  }

  const fetchVulnData = async () => {
    await Promise.all([
      fetchVulnDashboard(),
      fetchVulnLatestTasks(),
      fetchVulnRunningTasks()
    ])
    setVulnLoading(false)
  }

  const fetchVulnDashboard = async () => {
    try {
      const response = await getVulnDashboardSummary()
      setVulnDashboard(response.data)
    } catch (error) {
      console.error('Failed to fetch Vuln dashboard:', error)
    }
  }

  const fetchVulnLatestTasks = async () => {
    try {
      const response = await getLatestVulnTasks(10)
      setVulnLatestTasks(response.data || [])
    } catch (error) {
      console.error('Failed to fetch Vuln tasks:', error)
    }
  }

  const fetchVulnRunningTasks = async () => {
    try {
      const response = await getRunningVulnTasks()
      setVulnRunningTasks(response.data || [])
    } catch (error) {
      console.error('Failed to fetch Vuln running tasks:', error)
    }
  }

  const showMonitorTaskDetail = async (taskId) => {
    try {
      const response = await getPkgMonitorTaskDetail(taskId)
      setSelectedTask({ ...response.data, type: 'monitor' })
      setDetailModalVisible(true)
    } catch (error) {
      console.error('Failed to fetch task detail:', error)
    }
  }

  const getStatusTag = (status) => {
    const config = {
      completed: { color: 'success', icon: <CheckCircleOutlined />, text: 'COMPLETED' },
      success: { color: 'success', icon: <CheckCircleOutlined />, text: 'COMPLETED' },
      running: { color: 'processing', icon: <PlayCircleOutlined />, text: 'RUNNING' },
      started: { color: 'processing', icon: <PlayCircleOutlined />, text: 'RUNNING' },
      failed: { color: 'error', icon: <CloseCircleOutlined />, text: 'FAILED' },
      error: { color: 'error', icon: <CloseCircleOutlined />, text: 'FAILED' }
    }
    const conf =
      config[status] || { color: 'default', icon: null, text: status?.toUpperCase() }
    return (
      <Tag color={conf.color} icon={conf.icon}>
        {conf.text}
      </Tag>
    )
  }

  const getTaskTypeTag = (type) => {
    const config = {
      // IntelliRadar
      scheduled:      { color: 'blue',    text: 'SCHEDULED' },
      manual:         { color: 'purple',  text: 'MANUAL' },
      full:           { color: 'cyan',    text: 'FULL' },
      // PyGuard / PkgMonitor
      'pypi-release': { color: 'cyan',    text: 'PYPI RELEASE' },
      'pypi-update':  { color: 'blue',    text: 'PYPI UPDATE' },
      'npm-update':   { color: 'magenta', text: 'NPM UPDATE' },
    }
    const conf = config[type] || { color: 'default', text: type?.toUpperCase() }
    return <Tag color={conf.color}>{conf.text}</Tag>
  }

  const formatDuration = (seconds) => {
    if (!seconds) return 'N/A'
    const mins = Math.floor(seconds / 60)
    const secs = Math.floor(seconds % 60)
    return `${mins}m ${secs}s`
  }

  const formatDateTime = (datetime) => {
    if (!datetime) return 'N/A'
    const date = new Date(datetime)
    if (Number.isNaN(date.getTime())) return 'N/A'
    return date.toLocaleString('zh-CN', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    })
  }

  // Render functions - IntelliRadar
  const renderIntelliradarDashboard = () => {
    if (intelliradarLoading) {
      return (
        <div className="pipeline-monitor-loading">
          <Spin size="large" />
          <Text style={{ marginTop: 16 }}>Loading IntelliRadar Data...</Text>
        </div>
      )
    }

    const referenceTask = intelliradarRunningTasks[0] || intelliradarLatestTasks[0] || null

          return (
      <div className="pipeline-content">
        {intelliradarRunningTasks.length > 0 && (
          <div className="running-tasks-alert">
            <Card className="running-alert-card">
              <Space size="large" align="center" wrap>
                <PlayCircleOutlined spin style={{ fontSize: 32, color: '#1890ff' }} />
                <div>
                  <Title level={4} style={{ margin: 0 }}>
                    {intelliradarRunningTasks.length} Task{intelliradarRunningTasks.length > 1 ? 's' : ''} Running
                  </Title>
                <Text type="secondary">
                    Intelligence collection pipeline is actively running...
                </Text>
              </div>
                <Button type="primary" icon={<ReloadOutlined />} onClick={fetchIntelliradarDashboard}>
                  Refresh
                </Button>
              </Space>
            </Card>
            </div>
        )}

        <div className="dashboard-stats">
          <Row gutter={[16, 16]}>
            <Col xs={24} sm={24} md={12} lg={8}>
              <Card className="stat-card today-card">
                <div className="stat-card-header">
                  <FireOutlined className="stat-icon" />
                  <Title level={4}>Today</Title>
                </div>
                <Row gutter={[8, 16]}>
                  <Col xs={12} sm={12} span={12}>
                    <Statistic
                      title="Tasks"
                      value={intelliradarDashboard?.today?.total_tasks || 0}
                      valueStyle={{ color: '#667eea', fontSize: 28 }}
                    />
              </Col>
                  <Col span={12}>
                    <Statistic
                      title="Success Rate"
                      value={intelliradarDashboard?.today?.success_rate || 0}
                      suffix="%"
                      valueStyle={{ color: '#52c41a', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Intelligence"
                      value={intelliradarDashboard?.today?.total_intelligence || 0}
                      valueStyle={{ color: '#1890ff', fontSize: 24 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Sources"
                      value={intelliradarDashboard?.today?.success_sources || 0}
                      valueStyle={{ color: '#faad14', fontSize: 24 }}
                    />
              </Col>
            </Row>
              </Card>
            </Col>

            <Col xs={24} sm={24} md={12} lg={8}>
              <Card className="stat-card yesterday-card">
                <div className="stat-card-header">
                  <ClockCircleOutlined className="stat-icon" />
                  <Title level={4}>Yesterday</Title>
          </div>
                <Row gutter={[8, 16]}>
                  <Col span={12}>
                    <Statistic
                      title="Tasks"
                      value={intelliradarDashboard?.yesterday?.total_tasks || 0}
                      valueStyle={{ color: '#667eea', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Success Rate"
                      value={intelliradarDashboard?.yesterday?.success_rate || 0}
                      suffix="%"
                      valueStyle={{ color: '#52c41a', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Intelligence"
                      value={intelliradarDashboard?.yesterday?.total_intelligence || 0}
                      valueStyle={{ color: '#1890ff', fontSize: 24 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Sources"
                      value={intelliradarDashboard?.yesterday?.success_sources || 0}
                      valueStyle={{ color: '#faad14', fontSize: 24 }}
                    />
                  </Col>
                </Row>
              </Card>
            </Col>

            <Col xs={24} sm={24} md={12} lg={8}>
              <Card className="stat-card week-card">
                <div className="stat-card-header">
                  <BarChartOutlined className="stat-icon" />
                  <Title level={4}>This Week</Title>
                  </div>
                <Row gutter={[8, 16]}>
                  <Col span={12}>
                    <Statistic
                      title="Tasks"
                      value={intelliradarDashboard?.week?.total_tasks || 0}
                      valueStyle={{ color: '#667eea', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Success Rate"
                      value={intelliradarDashboard?.week?.success_rate || 0}
                      suffix="%"
                      valueStyle={{ color: '#52c41a', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Intelligence"
                      value={intelliradarDashboard?.week?.total_intelligence || 0}
                      valueStyle={{ color: '#1890ff', fontSize: 24 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Sources"
                      value={intelliradarDashboard?.week?.success_sources || 0}
                      valueStyle={{ color: '#faad14', fontSize: 24 }}
                    />
                  </Col>
                </Row>
              </Card>
            </Col>
          </Row>
        </div>

        <div className="monitor-content">
          <Card
            title={
              <Space>
                <DatabaseOutlined />
                <span>Recent IntelliRadar Tasks</span>
              </Space>
            }
            className="tasks-card"
          >
            <Table
              dataSource={intelliradarLatestTasks}
              columns={[
    {
      title: 'Task ID',
      dataIndex: 'task_id',
      key: 'task_id',
      width: 280,
      render: (id) =>
        id ? (
          <Text code copyable style={{ fontSize: '12px', whiteSpace: 'nowrap' }}>
            {id}
          </Text>
        ) : (
          <Text type="secondary">-</Text>
        )
    },
    {
      title: 'Type',
      dataIndex: 'task_type',
      key: 'task_type',
      width: 120,
      align: 'center',
      render: (type) => getTaskTypeTag(type)
    },
    {
      title: 'Status',
      dataIndex: 'status',
      key: 'status',
      width: 120,
      align: 'center',
      render: (status) => getStatusTag(status)
    },
    {
      title: 'Sources',
      key: 'sources',
      width: 120,
      align: 'center',
      render: (record) => (
        <Space direction="vertical" size={0}>
          <Text strong style={{ color: '#52c41a' }}>
            {record.success_sources || 0}
          </Text>
          <Text type="secondary" style={{ fontSize: '12px' }}>
            / {record.total_sources || 0}
          </Text>
        </Space>
      )
    },
    {
      title: 'Intelligence',
      key: 'intelligence',
      width: 100,
      align: 'center',
      render: (record) => (
        <Text strong style={{ color: '#1890ff' }}>
          {record.merger_result?.merged_count || 0}
        </Text>
      )
    },
    {
      title: 'Duration',
      dataIndex: 'total_duration',
      key: 'duration',
      width: 100,
      align: 'center',
      render: (duration) => <Text>{formatDuration(duration)}</Text>
    },
    {
      title: 'Start Time',
      dataIndex: 'start_time',
      key: 'start_time',
      width: 160,
      render: (time) => <Text type="secondary">{formatDateTime(time)}</Text>
    },
    {
      title: 'Action',
      key: 'action',
      width: 100,
      align: 'center',
      render: (record) => (
        <Button
          type="link"
          size="small"
          icon={<EyeOutlined />}
                      onClick={() => showIntelliradarTaskDetail(record.task_id)}
        >
          Detail
        </Button>
      )
    }
              ]}
              rowKey="task_id"
              pagination={
                intelliradarLatestTasks.length > 5 ? {
                  pageSize: 5,
                  showSizeChanger: false,
                  showTotal: (total) => `Total ${total} tasks`
                } : false
              }
              size="small"
              scroll={{ x: 1000 }}
            />
          </Card>
        </div>
      </div>
    )
  }

  // Render functions - PyGuard Monitor
  const renderMonitorDashboard = () => {
    if (monitorLoading) {
    return (
      <div className="pipeline-monitor-loading">
        <Spin size="large" />
          <Text style={{ marginTop: 16 }}>Loading Monitor Data...</Text>
      </div>
    )
  }

  return (
      <div className="pipeline-content">
        {monitorRunningTasks.length > 0 && (
        <div className="running-tasks-alert">
          <Card className="running-alert-card">
            <Space size="large" align="center" wrap>
                <SafetyCertificateOutlined spin style={{ fontSize: 32, color: '#52c41a' }} />
              <div>
                <Title level={4} style={{ margin: 0 }}>
                    {monitorRunningTasks.length} Monitor Task{monitorRunningTasks.length > 1 ? 's' : ''} Running
                </Title>
                <Text type="secondary">
                    PyPI package monitoring is actively scanning...
                </Text>
              </div>
                <Button type="primary" icon={<ReloadOutlined />} onClick={fetchMonitorDashboard}>
                Refresh
              </Button>
            </Space>
          </Card>
        </div>
      )}

      <div className="dashboard-stats">
        <Row gutter={[16, 16]}>
          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card today-card">
              <div className="stat-card-header">
                <FireOutlined className="stat-icon" />
                <Title level={4}>Today</Title>
              </div>
              <Row gutter={[8, 16]}>
                <Col xs={12} sm={12} span={12}>
                  <Statistic
                    title="Tasks"
                      value={monitorDashboard?.today?.total_tasks || 0}
                    valueStyle={{ color: '#667eea', fontSize: 28 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Success Rate"
                      value={monitorDashboard?.today?.success_rate || 0}
                    suffix="%"
                    valueStyle={{ color: '#52c41a', fontSize: 28 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                      title="Packages"
                      value={monitorDashboard?.today?.total_packages || 0}
                    valueStyle={{ color: '#1890ff', fontSize: 24 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                      title="Malicious"
                      value={monitorDashboard?.today?.total_malicious_detected || 0}
                      valueStyle={{ color: '#ff4d4f', fontSize: 24 }}
                  />
                </Col>
              </Row>
            </Card>
          </Col>

          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card yesterday-card">
              <div className="stat-card-header">
                <ClockCircleOutlined className="stat-icon" />
                <Title level={4}>Yesterday</Title>
              </div>
              <Row gutter={[8, 16]}>
                <Col xs={12} sm={12} span={12}>
                  <Statistic
                    title="Tasks"
                      value={monitorDashboard?.yesterday?.total_tasks || 0}
                    valueStyle={{ color: '#667eea', fontSize: 28 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Success Rate"
                      value={monitorDashboard?.yesterday?.success_rate || 0}
                    suffix="%"
                    valueStyle={{ color: '#52c41a', fontSize: 28 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                      title="Packages"
                      value={monitorDashboard?.yesterday?.total_packages || 0}
                    valueStyle={{ color: '#1890ff', fontSize: 24 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                      title="Malicious"
                      value={monitorDashboard?.yesterday?.total_malicious_detected || 0}
                      valueStyle={{ color: '#ff4d4f', fontSize: 24 }}
                  />
                </Col>
              </Row>
            </Card>
          </Col>

          <Col xs={24} sm={24} md={12} lg={8}>
            <Card className="stat-card week-card">
              <div className="stat-card-header">
                <BarChartOutlined className="stat-icon" />
                <Title level={4}>This Week</Title>
              </div>
              <Row gutter={[8, 16]}>
                <Col xs={12} sm={12} span={12}>
                  <Statistic
                    title="Tasks"
                      value={monitorDashboard?.week?.total_tasks || 0}
                    valueStyle={{ color: '#667eea', fontSize: 28 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Success Rate"
                      value={monitorDashboard?.week?.success_rate || 0}
                    suffix="%"
                    valueStyle={{ color: '#52c41a', fontSize: 28 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                      title="Packages"
                      value={monitorDashboard?.week?.total_packages || 0}
                    valueStyle={{ color: '#1890ff', fontSize: 24 }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                      title="Malicious"
                      value={monitorDashboard?.week?.total_malicious_detected || 0}
                      valueStyle={{ color: '#ff4d4f', fontSize: 24 }}
                  />
                </Col>
              </Row>
            </Card>
          </Col>
        </Row>
      </div>

        <div className="monitor-content">
          <Card
            title={
              <Space>
                <SafetyCertificateOutlined />
                <span>Recent PkgGuard Monitor Tasks</span>
            </Space>
            }
            className="tasks-card"
          >
            <Table
              dataSource={monitorLatestTasks}
              columns={[
                {
                  title: 'Task ID',
                  dataIndex: ['metadata', 'task_id'],
                  key: 'task_id',
                  width: 280,
                  render: (id) => (
                    <Text code copyable style={{ fontSize: '12px', whiteSpace: 'nowrap' }}>
                      {id}
                    </Text>
                  )
                },
                {
                  title: 'Status',
                  dataIndex: 'status',
                  key: 'status',
                  width: 120,
                  align: 'center',
                  render: (status) => getStatusTag(status)
                },
                {
                  title: 'Packages',
                  key: 'packages',
                  width: 120,
                  align: 'center',
                  render: (record) => (
                    <Space direction="vertical" size={0}>
                      <Text strong style={{ color: '#52c41a' }}>
                        {record.metadata?.success_packages || 0}
                      </Text>
                      <Text type="secondary" style={{ fontSize: '12px' }}>
                        / {record.metadata?.total_packages || 0}
                      </Text>
            </Space>
                  )
                },
                {
                  title: 'Malicious',
                  key: 'malicious',
                  width: 100,
                  align: 'center',
                  render: (record) => (
                    <Text strong style={{ color: '#ff4d4f' }}>
                      {record.metadata?.total_malicious_detected || 0}
                </Text>
                  )
                },
                {
                  title: 'Duration',
                  dataIndex: ['metadata', 'total_duration'],
                  key: 'duration',
                  width: 100,
                  align: 'center',
                  render: (duration) => <Text>{formatDuration(duration)}</Text>
                },
                {
                  title: 'Start Time',
                  dataIndex: 'timestamp',
                  key: 'start_time',
                  width: 160,
                  render: (time) => <Text type="secondary">{formatDateTime(time)}</Text>
                },
                {
                  title: 'Action',
                  key: 'action',
                  width: 100,
                  align: 'center',
                  render: (record) => (
                  <Button
                    type="link"
                    size="small"
                    icon={<EyeOutlined />}
                      onClick={() => showMonitorTaskDetail(record.metadata?.task_id)}
                  >
                      Detail
                  </Button>
                  )
                }
              ]}
              rowKey={(record) => record.metadata?.task_id}
            pagination={
                monitorLatestTasks.length > 5 ? {
                pageSize: 5,
                showSizeChanger: false,
                showTotal: (total) => `Total ${total} tasks`
              } : false
            }
            size="small"
            scroll={{ x: 1000 }}
          />
        </Card>
      </div>
      </div>
    )
  }

  // Render functions - SkillGuard Monitor
  const renderSkillguardDashboard = () => {
    if (skillguardLoading) {
      return (
        <div className="pipeline-monitor-loading">
          <Spin size="large" />
          <Text style={{ marginTop: 16 }}>Loading SkillGuard Data...</Text>
        </div>
      )
    }

    return (
      <div className="pipeline-content">
        {skillguardRunningTasks.length > 0 && (
          <div className="running-tasks-alert">
            <Card className="running-alert-card">
              <Space size="large" align="center" wrap>
                <ThunderboltOutlined spin style={{ fontSize: 32, color: '#f59e0b' }} />
                <div>
                  <Title level={4} style={{ margin: 0 }}>
                    {skillguardRunningTasks.length} SkillGuard Task{skillguardRunningTasks.length > 1 ? 's' : ''} Running
                  </Title>
                  <Text type="secondary">
                    Skill security scanning is actively running...
                  </Text>
                </div>
                <Button type="primary" icon={<ReloadOutlined />} onClick={fetchSkillguardDashboard}>
                  Refresh
                </Button>
              </Space>
            </Card>
          </div>
        )}

        <div className="dashboard-stats">
          <Row gutter={[16, 16]}>
            <Col xs={24} sm={24} md={12} lg={8}>
              <Card className="stat-card today-card">
                <div className="stat-card-header">
                  <FireOutlined className="stat-icon" />
                  <Title level={4}>Today</Title>
                </div>
                <Row gutter={[8, 16]}>
                  <Col xs={12} sm={12} span={12}>
                    <Statistic
                      title="Tasks"
                      value={skillguardDashboard?.today?.total_tasks || 0}
                      valueStyle={{ color: '#667eea', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Success Rate"
                      value={skillguardDashboard?.today?.success_rate || 0}
                      suffix="%"
                      valueStyle={{ color: '#52c41a', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Skills"
                      value={skillguardDashboard?.today?.total_skills || 0}
                      valueStyle={{ color: '#f59e0b', fontSize: 24 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Malicious"
                      value={skillguardDashboard?.today?.total_malicious_detected || 0}
                      valueStyle={{ color: '#ff4d4f', fontSize: 24 }}
                    />
                  </Col>
                </Row>
              </Card>
            </Col>

            <Col xs={24} sm={24} md={12} lg={8}>
              <Card className="stat-card yesterday-card">
                <div className="stat-card-header">
                  <ClockCircleOutlined className="stat-icon" />
                  <Title level={4}>Yesterday</Title>
                </div>
                <Row gutter={[8, 16]}>
                  <Col xs={12} sm={12} span={12}>
                    <Statistic
                      title="Tasks"
                      value={skillguardDashboard?.yesterday?.total_tasks || 0}
                      valueStyle={{ color: '#667eea', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Success Rate"
                      value={skillguardDashboard?.yesterday?.success_rate || 0}
                      suffix="%"
                      valueStyle={{ color: '#52c41a', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Skills"
                      value={skillguardDashboard?.yesterday?.total_skills || 0}
                      valueStyle={{ color: '#f59e0b', fontSize: 24 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Malicious"
                      value={skillguardDashboard?.yesterday?.total_malicious_detected || 0}
                      valueStyle={{ color: '#ff4d4f', fontSize: 24 }}
                    />
                  </Col>
                </Row>
              </Card>
            </Col>

            <Col xs={24} sm={24} md={12} lg={8}>
              <Card className="stat-card week-card">
                <div className="stat-card-header">
                  <BarChartOutlined className="stat-icon" />
                  <Title level={4}>This Week</Title>
                </div>
                <Row gutter={[8, 16]}>
                  <Col xs={12} sm={12} span={12}>
                    <Statistic
                      title="Tasks"
                      value={skillguardDashboard?.week?.total_tasks || 0}
                      valueStyle={{ color: '#667eea', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Success Rate"
                      value={skillguardDashboard?.week?.success_rate || 0}
                      suffix="%"
                      valueStyle={{ color: '#52c41a', fontSize: 28 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Skills"
                      value={skillguardDashboard?.week?.total_skills || 0}
                      valueStyle={{ color: '#f59e0b', fontSize: 24 }}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Malicious"
                      value={skillguardDashboard?.week?.total_malicious_detected || 0}
                      valueStyle={{ color: '#ff4d4f', fontSize: 24 }}
                    />
                  </Col>
                </Row>
              </Card>
            </Col>
          </Row>
        </div>

        <div className="monitor-content">
          <Card
            title={
              <Space>
                <ThunderboltOutlined />
                <span>Recent SkillGuard Tasks</span>
              </Space>
            }
            className="tasks-card"
          >
            <Table
              dataSource={skillguardLatestTasks}
              columns={[
                {
                  title: 'Task ID',
                  dataIndex: ['metadata', 'task_id'],
                  key: 'task_id',
                  width: 280,
                  render: (id) => (
                    <Text code copyable style={{ fontSize: '12px', whiteSpace: 'nowrap' }}>
                      {id}
                    </Text>
                  )
                },
                {
                  title: 'Status',
                  dataIndex: 'status',
                  key: 'status',
                  width: 120,
                  align: 'center',
                  render: (status) => getStatusTag(status)
                },
                {
                  title: 'Skills',
                  key: 'skills',
                  width: 120,
                  align: 'center',
                  render: (record) => (
                    <Space direction="vertical" size={0}>
                      <Text strong style={{ color: '#52c41a' }}>
                        {record.metadata?.success_skills || 0}
                      </Text>
                      <Text type="secondary" style={{ fontSize: '12px' }}>
                        / {record.metadata?.total_skills || 0}
                      </Text>
                    </Space>
                  )
                },
                {
                  title: 'Malicious',
                  key: 'malicious',
                  width: 100,
                  align: 'center',
                  render: (record) => (
                    <Text strong style={{ color: '#ff4d4f' }}>
                      {record.metadata?.total_malicious_detected || 0}
                    </Text>
                  )
                },
                {
                  title: 'Duration',
                  dataIndex: ['metadata', 'total_duration'],
                  key: 'duration',
                  width: 100,
                  align: 'center',
                  render: (duration) => <Text>{formatDuration(duration)}</Text>
                },
                {
                  title: 'Start Time',
                  dataIndex: 'timestamp',
                  key: 'start_time',
                  width: 160,
                  render: (time) => <Text type="secondary">{formatDateTime(time)}</Text>
                },
                {
                  title: 'Action',
                  key: 'action',
                  width: 100,
                  align: 'center',
                  render: (record) => (
                    <Button
                      type="link"
                      size="small"
                      icon={<EyeOutlined />}
                      onClick={() => showSkillguardTaskDetail(record.metadata?.task_id)}
                    >
                      Detail
                    </Button>
                  )
                }
              ]}
              rowKey={(record) => record.metadata?.task_id || record._id}
              pagination={
                skillguardLatestTasks.length > 5 ? {
                  pageSize: 5,
                  showSizeChanger: false,
                  showTotal: (total) => `Total ${total} tasks`
                } : false
              }
              size="small"
              scroll={{ x: 1000 }}
            />
          </Card>
        </div>
      </div>
    )
  }

  const renderVulnDashboard = () => {
    const totals = vulnDashboard?.advisory_totals || {}
    const today = vulnDashboard?.today || {}
    const latest = vulnDashboard?.latest_task
    const statusColor = (s) => s === 'completed' ? 'green' : s === 'running' ? 'blue' : s === 'failed' ? 'red' : 'default'
    const columns = [
      { title: 'Task ID', dataIndex: 'task_id', key: 'task_id', width: 280,
        render: (id) => id ? (
          <Text code copyable style={{ fontSize: '12px', whiteSpace: 'nowrap' }}>{id}</Text>
        ) : <Text type="secondary">-</Text> },
      { title: 'Started', dataIndex: 'start_time', key: 'start_time', width: 170,
        render: (v) => <Text style={{ fontSize: '12px', whiteSpace: 'nowrap' }}>{v ? new Date(v).toLocaleString() : '-'}</Text> },
      { title: 'Status', dataIndex: 'status', key: 'status', width: 110,
        render: (v) => <Tag color={statusColor(v)}>{v}</Tag> },
      { title: 'OSV vulns', key: 'osv', width: 110, align: 'right',
        render: (_, r) => (r.osv?.total_vulns ?? 0).toLocaleString() },
      { title: 'Snyk new', key: 'snyk', width: 100, align: 'right',
        render: (_, r) => (r.snyk?.total_new ?? 0).toLocaleString() },
      { title: 'Advisories', dataIndex: 'collection_size', key: 'collection_size', width: 110, align: 'right',
        render: (v) => (v ?? 0).toLocaleString() },
      { title: 'Duration', dataIndex: 'total_duration', key: 'total_duration', width: 100, align: 'right',
        render: (v) => v ? `${Math.round(v)}s` : '-' },
    ]
    return (
      <div>
        <Row gutter={16} style={{ marginBottom: 16 }}>
          <Col xs={12} sm={6}><Card><Statistic title="Total advisories" value={totals.total || 0} /></Card></Col>
          <Col xs={12} sm={6}><Card><Statistic title="From OSV" value={totals.osv || 0} valueStyle={{ color: '#1677ff' }} /></Card></Col>
          <Col xs={12} sm={6}><Card><Statistic title="From Snyk" value={totals.snyk || 0} valueStyle={{ color: '#722ed1' }} /></Card></Col>
          <Col xs={12} sm={6}><Card><Statistic title="Runs today" value={today.total || 0} suffix={today.failed ? `(${today.failed} failed)` : ''} /></Card></Col>
        </Row>
        {vulnRunningTasks.length > 0 && (
          <Card size="small" style={{ marginBottom: 16 }}>
            <Spin spinning={false} />
            <Tag color="blue">running</Tag> A vulnerability collection is in progress ({vulnRunningTasks[0]?.task_id})
          </Card>
        )}
        <Card title="Recent collection runs (OSV + Snyk → vuln_advisories)" size="small">
          {vulnLoading ? <Spin /> : (vulnLatestTasks.length === 0
            ? <Empty description="No runs yet" />
            : <Table rowKey="task_id" size="small" pagination={false}
                columns={columns} dataSource={vulnLatestTasks} scroll={{ x: 'max-content' }} />)}
          {latest?.osv?.by_ecosystem?.length > 0 && (
            <div style={{ marginTop: 12, fontSize: 12, color: '#888' }}>
              Latest OSV by ecosystem: {latest.osv.by_ecosystem.map(e => `${e.ecosystem} ${e.vulns}`).join(' · ')}
            </div>
          )}
        </Card>
      </div>
    )
  }

  // Modal for task details
  const renderTaskDetailModal = () => {
    if (!selectedTask) return null

    if (selectedTask.type === 'skillguard') {
      const metadata = selectedTask.metadata || {}

      return (
        <Modal
          title={
            <Space>
              <ThunderboltOutlined />
              <span>SkillGuard Task Details</span>
            </Space>
          }
          open={detailModalVisible}
          onCancel={() => setDetailModalVisible(false)}
          footer={null}
          width={1200}
          className="task-detail-modal"
        >
          <Descriptions bordered column={2} size="small">
            <Descriptions.Item label="Task ID" span={2}>
              <Text code copyable>{metadata.task_id}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="Task Type">
              <Tag color="orange">SKILL MONITOR</Tag>
            </Descriptions.Item>
            <Descriptions.Item label="Status">
              {getStatusTag(selectedTask.status)}
            </Descriptions.Item>
            <Descriptions.Item label="Start Time">
              {formatDateTime(metadata.start_time)}
            </Descriptions.Item>
            <Descriptions.Item label="End Time">
              {formatDateTime(metadata.end_time)}
            </Descriptions.Item>
            <Descriptions.Item label="Duration">
              {formatDuration(metadata.total_duration)}
            </Descriptions.Item>
            <Descriptions.Item label="Workers">
              {metadata.workers || 1}
            </Descriptions.Item>
            <Descriptions.Item label="Total Skills">
              {metadata.total_skills || 0}
            </Descriptions.Item>
            <Descriptions.Item label="Success Skills">
              <Text type="success">{metadata.success_skills || 0}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="Failed Skills">
              <Text type="danger">{metadata.failed_skills || 0}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="Total Malicious">
              <Text type="danger" strong>{metadata.total_malicious_detected || 0}</Text>
            </Descriptions.Item>
          </Descriptions>

          {metadata.malicious_skills && metadata.malicious_skills.length > 0 && (
            <>
              <Title level={5} style={{ marginTop: 24 }}>
                Malicious Skills Detected
              </Title>
              <Table
                dataSource={metadata.malicious_skills}
                rowKey={(record) => record.sg_id || record.id}
                pagination={{ pageSize: 10 }}
                size="small"
                columns={[
                  {
                    title: 'Skill ID',
                    dataIndex: 'sg_id',
                    key: 'sg_id',
                    width: 200,
                    render: (id) => <Text code style={{ fontSize: '12px' }}>{id}</Text>
                  },
                  {
                    title: 'Name',
                    dataIndex: 'name',
                    key: 'name',
                    width: 200,
                    ellipsis: true,
                    render: (name) => <Text strong>{name}</Text>
                  },
                  {
                    title: 'Status',
                    key: 'status',
                    width: 120,
                    align: 'center',
                    render: () => (
                      <Tag color="error" style={{ padding: '4px 12px', fontSize: '13px', fontWeight: 500 }}>
                        Malicious
                      </Tag>
                    )
                  }
                ]}
              />
            </>
          )}
        </Modal>
      )
    }

    if (selectedTask.type === 'monitor') {
      const metadata = selectedTask.metadata || {}
      const toolStats = metadata.tool_statistics || {}
      
      return (
        <Modal
          title={
            <Space>
              <SafetyCertificateOutlined />
              <span>PkgGuard Monitor Task Details</span>
            </Space>
          }
          open={detailModalVisible}
          onCancel={() => setDetailModalVisible(false)}
          footer={null}
          width={1200}
          className="task-detail-modal"
        >
          <Descriptions bordered column={2} size="small">
            <Descriptions.Item label="Task ID" span={2}>
              <Text code copyable>{metadata.task_id}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="Task Type">
              {(() => {
                const t = selectedTask.task_type || metadata.task_type
                const cfg = {
                  'pypi-release': { color: 'cyan',   text: 'PYPI RELEASE MONITOR' },
                  'pypi-update':  { color: 'blue',   text: 'PYPI UPDATE MONITOR' },
                  'npm-update':   { color: 'magenta', text: 'NPM UPDATE MONITOR' },
                }
                const c = cfg[t] || { color: 'default', text: (t || 'MONITOR').toUpperCase() }
                return <Tag color={c.color}>{c.text}</Tag>
              })()}
            </Descriptions.Item>
            <Descriptions.Item label="Status">
              {getStatusTag(selectedTask.status)}
            </Descriptions.Item>
            <Descriptions.Item label="Start Time">
              {formatDateTime(metadata.start_time)}
            </Descriptions.Item>
            <Descriptions.Item label="End Time">
              {formatDateTime(metadata.end_time)}
            </Descriptions.Item>
            <Descriptions.Item label="Duration">
              {formatDuration(metadata.total_duration)}
            </Descriptions.Item>
            <Descriptions.Item label="Workers">
              {metadata.workers || 1}
            </Descriptions.Item>
            <Descriptions.Item label="Total Packages">
              {metadata.total_packages || 0}
            </Descriptions.Item>
            <Descriptions.Item label="Success Packages">
              <Text type="success">{metadata.success_packages || 0}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="Failed Packages">
              <Text type="danger">{metadata.failed_packages || 0}</Text>
            </Descriptions.Item>
            <Descriptions.Item label="Total Malicious">
              <Text type="danger" strong>{metadata.total_malicious_detected || 0}</Text>
            </Descriptions.Item>
          </Descriptions>

          <Title level={5} style={{ marginTop: 24 }}>
            Detection Tool Statistics
          </Title>
          <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
            {Object.entries(toolStats).map(([toolName, stats]) => (
              <Col xs={12} sm={8} md={6} lg={4} xl={4} key={toolName}>
                <Card size="small" className="tool-stat-card">
                  <Statistic
                    title={toolName.toUpperCase()}
                    value={stats.malicious_count || 0}
                    suffix={`/ ${(stats.malicious_count || 0) + (stats.benign_count || 0)}`}
                    valueStyle={{ 
                      color: stats.malicious_count > 0 ? '#ff4d4f' : '#52c41a',
                      fontSize: 20
                    }}
                  />
                  <div style={{ marginTop: 8, fontSize: 12 }}>
                    <Text type="success">Benign: {stats.benign_count || 0}</Text>
                    <br />
                    <Text type="danger">Malicious: {stats.malicious_count || 0}</Text>
                  </div>
                </Card>
              </Col>
            ))}
          </Row>

          {metadata.package_results && metadata.package_results.length > 0 && (
            <>
              <Title level={5} style={{ marginTop: 24 }}>
                Package Detection Results
              </Title>
              <Table
                dataSource={metadata.package_results}
                rowKey={(record) => `${record.package}-${record.version}`}
                pagination={{ pageSize: 10 }}
                size="middle"
                scroll={{ x: 1000 }}
                columns={[
                  {
                    title: 'Package',
                    dataIndex: 'package',
                    key: 'package',
                    width: 220,
                    ellipsis: {
                      showTitle: false,
                    },
                    render: (pkg) => (
                      <Tooltip placement="topLeft" title={pkg}>
                        <Text strong style={{ display: 'block' }}>{pkg}</Text>
                      </Tooltip>
                    )
                  },
                  {
                    title: 'Version',
                    dataIndex: 'version',
                    key: 'version',
                    width: 200,
                    ellipsis: {
                      showTitle: false,
                    },
                    render: (version) => (
                      <Tooltip placement="topLeft" title={version}>
                        <Text 
                          code 
                          style={{ 
                            fontSize: '12px',
                            display: 'block',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                            maxWidth: '180px'
                          }}
                        >
                          {version}
                        </Text>
                      </Tooltip>
                    )
                  },
                  {
                    title: 'Status',
                    dataIndex: 'status',
                    key: 'status',
                    width: 140,
                    align: 'center',
                    render: (status) => getStatusTag(status)
                  },
                  {
                    title: 'Duration',
                    dataIndex: 'duration',
                    key: 'duration',
                    width: 110,
                    align: 'center',
                    render: (dur) => (
                      <Text type="secondary">
                        {formatDuration(dur)}
                      </Text>
                    )
                  },
                  {
                    title: 'Detection',
                    dataIndex: 'detection_results',
                    key: 'detection',
                    width: 160,
                    align: 'center',
                    render: (results) => {
                      if (!results) return <Text type="secondary">-</Text>
                      const maliciousCount = Object.values(results).filter(r => r === 1).length
                      return maliciousCount > 0 ? (
                        <Tag 
                          color="error" 
                          style={{ 
                            padding: '4px 12px',
                            fontSize: '13px',
                            fontWeight: 500
                          }}
                        >
                          {maliciousCount} tools flagged
                        </Tag>
                      ) : (
                        <Tag 
                          color="success"
                          style={{ 
                            padding: '4px 12px',
                            fontSize: '13px',
                            fontWeight: 500
                          }}
                        >
                          Clean
                        </Tag>
                      )
                    }
                  }
                ]}
              />
            </>
          )}
        </Modal>
      )
    }

    // IntelliRadar task detail modal (original code)
    return (
      <Modal
        title={
          <Space>
            <DatabaseOutlined />
            <span>IntelliRadar Task Details</span>
          </Space>
        }
        open={detailModalVisible}
        onCancel={() => setDetailModalVisible(false)}
        footer={null}
        width={1000}
        className="task-detail-modal"
      >
            <Descriptions bordered column={2} size="small">
              <Descriptions.Item label="Task ID" span={2}>
                <Text code copyable>{selectedTask.task_id}</Text>
              </Descriptions.Item>
              <Descriptions.Item label="Type">
                {getTaskTypeTag(selectedTask.task_type)}
              </Descriptions.Item>
              <Descriptions.Item label="Status">
                {getStatusTag(selectedTask.status)}
              </Descriptions.Item>
              <Descriptions.Item label="Start Time">
                {formatDateTime(selectedTask.start_time)}
              </Descriptions.Item>
              <Descriptions.Item label="End Time">
                {formatDateTime(selectedTask.end_time)}
              </Descriptions.Item>
              <Descriptions.Item label="Duration">
                {formatDuration(selectedTask.total_duration)}
              </Descriptions.Item>
              <Descriptions.Item label="Workers">
                {selectedTask.workers}
              </Descriptions.Item>
            </Descriptions>

            <Title level={5} style={{ marginTop: 24 }}>
              Source execution results
            </Title>
            <Table
              dataSource={selectedTask.source_results}
              rowKey="source"
              pagination={false}
              size="small"
              columns={[
                {
                  title: 'Source',
                  dataIndex: 'source',
                  key: 'source',
                  render: (source) => <Tag color="blue">{source}</Tag>
                },
                {
                  title: 'Status',
                  dataIndex: 'status',
                  key: 'status',
                  render: (status) => getStatusTag(status)
                },
                {
                  title: 'Links Discovered',
                  dataIndex: 'links_discovered',
                  key: 'links_discovered',
                  align: 'center'
                },
                {
                  title: 'Content Saved',
                  dataIndex: 'content_saved',
                  key: 'content_saved',
                  align: 'center'
                },
                {
                  title: 'Failed',
                  dataIndex: 'links_failed',
                  key: 'links_failed',
                  align: 'center',
                  render: (failed) => (
                    <Text type={failed > 0 ? 'danger' : 'secondary'}>{failed}</Text>
                  )
                },
                {
                  title: 'Duration',
                  dataIndex: 'duration',
                  key: 'duration',
                  align: 'center',
                  render: (dur) => `${Number.isFinite(dur) ? dur.toFixed(1) : '0.0'}s`
                }
              ]}
            />

            {selectedTask.merger_result && (
              <>
                <Title level={5} style={{ marginTop: 24 }}>
                  Intelligence merger result
                </Title>
                <Card size="small">
                  <Space direction="vertical" style={{ width: '100%' }}>
                    <Statistic
                      title="Total intelligence packages merged"
                      value={selectedTask.merger_result.merged_count}
                      prefix={<ThunderboltOutlined />}
                    />
                    {selectedTask.merger_result.confidence_stats && (
                      <div>
                        <Text strong>Confidence distribution:</Text>
                        <Row gutter={16} style={{ marginTop: 8 }}>
                          <Col span={8}>
                            <Tag color="success">
                              HIGH: {selectedTask.merger_result.confidence_stats.high || 0}
                            </Tag>
                          </Col>
                          <Col span={8}>
                            <Tag color="warning">
                              MEDIUM: {selectedTask.merger_result.confidence_stats.medium || 0}
                            </Tag>
                          </Col>
                          <Col span={8}>
                            <Tag color="error">
                              LOW: {selectedTask.merger_result.confidence_stats.low || 0}
                            </Tag>
                          </Col>
                        </Row>
                      </div>
                    )}
                  </Space>
                </Card>
              </>
        )}
      </Modal>
    )
  }

  return (
    <div className="pipeline-monitor">
      <div className="unified-hero">
        <h2 className="unified-hero-title">
          <RocketOutlined /> Pipeline Monitor
        </h2>
        <p className="unified-hero-subtitle">
          Visualize the MaliVerse collection pipelines in real time. Track IntelliRadar threat intelligence gathering and PyPI package monitoring—in one unified dashboard.
        </p>
        <div className="unified-hero-badge">
          <span className="unified-hero-badge-label">Powered by</span>
          <span className="unified-hero-badge-value">All Engines</span>
        </div>
      </div>

      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        size="large"
        className="pipeline-tabs"
        items={[
          {
            key: 'intelliradar',
            label: (
              <span>
                <BugOutlined /> IntelliRadar Pipeline
              </span>
            ),
            children: renderIntelliradarDashboard()
          },
          {
            key: 'monitor',
            label: (
              <span>
                <SafetyCertificateOutlined /> PkgGuard Monitor
              </span>
            ),
            children: renderMonitorDashboard()
          },
          {
            key: 'skillguard',
            label: (
              <span>
                <ThunderboltOutlined /> SkillGuard Monitor
              </span>
            ),
            children: renderSkillguardDashboard()
          },
          {
            key: 'vuln',
            label: (
              <span>
                <BugOutlined /> Vulnerability Feed
              </span>
            ),
            children: renderVulnDashboard()
          }
        ]}
      />

      {renderTaskDetailModal()}
    </div>
  )
}

export default PipelineMonitor
