import React, { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import {
  Card,
  Typography,
  Tag,
  Button,
  Spin,
  Alert,
  Row,
  Col,
  Divider,
  Descriptions,
  Space,
  Tooltip,
  Progress,
  Collapse,
  Statistic,
  Empty
} from 'antd'
import {
  ArrowLeftOutlined,
  ThunderboltOutlined,
  SafetyCertificateOutlined,
  ClockCircleOutlined,
  LinkOutlined,
  WarningOutlined,
  CheckCircleOutlined,
  ExclamationCircleOutlined,
  CloseCircleOutlined,
  CodeOutlined,
  DatabaseOutlined,
  FileTextOutlined,
  GithubOutlined,
  StarOutlined,
  ForkOutlined,
  FolderOutlined,
  CloudDownloadOutlined
} from '@ant-design/icons'
import { getSkillGuardSkillDetail } from '../services/skillguardApi'
import './SkillGuardDetail.css'

const { Title, Text, Paragraph } = Typography
const { Panel } = Collapse

const SkillGuardDetail = () => {
  const { sgId } = useParams()
  const navigate = useNavigate()

  const [skillData, setSkillData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    fetchSkillDetail()
  }, [sgId])

  const fetchSkillDetail = async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await getSkillGuardSkillDetail(sgId)
      setSkillData(data)
    } catch (err) {
      console.error('Failed to fetch skill detail:', err)
      setError(err.message || 'Failed to load skill details')
    } finally {
      setLoading(false)
    }
  }

  const getRiskColor = (score) => {
    if (score >= 60) return '#ff4d4f'
    if (score >= 40) return '#faad14'
    if (score >= 20) return '#1890ff'
    return '#52c41a'
  }

  const getRiskLevel = (score) => {
    if (score >= 60) return 'HIGH'
    if (score >= 40) return 'MEDIUM'
    if (score >= 20) return 'LOW'
    return 'SAFE'
  }

  const getRiskLevelColor = (score) => {
    if (score >= 60) return 'red'
    if (score >= 40) return 'orange'
    if (score >= 20) return 'blue'
    return 'green'
  }

  const getFlagColor = (flag) => {
    switch (flag) {
      case 'malicious': return 'red'
      case 'benign': return 'green'
      case 'timeout': return 'orange'
      case 'error': return 'volcano'
      default: return 'default'
    }
  }

  const getResultIcon = (result) => {
    if (result === 1) return <WarningOutlined style={{ color: '#ff4d4f' }} />
    if (result === 0) return <SafetyCertificateOutlined style={{ color: '#52c41a' }} />
    if (result === 2) return <ClockCircleOutlined style={{ color: '#faad14' }} />
    if (result === 3) return <ExclamationCircleOutlined style={{ color: '#ff4d4f' }} />
    return <ExclamationCircleOutlined style={{ color: '#8c8c8c' }} />
  }

  const getResultText = (result) => {
    if (result === 1) return 'Malicious'
    if (result === 0) return 'Benign'
    if (result === 2) return 'Timeout'
    if (result === 3) return 'Error'
    return 'Unknown'
  }

  const getResultColor = (result) => {
    if (result === 1) return 'red'
    if (result === 0) return 'green'
    if (result === 2) return 'orange'
    if (result === 3) return 'volcano'
    return 'default'
  }

  const formatFileSize = (bytes) => {
    if (!bytes) return '-'
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  }

  // Render skill_security_scan report
  const renderSecurityScanReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') {
      return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    }

    try {
      const report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr

      return (
        <div style={{ padding: '12px' }}>
          {/* Summary */}
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={6}>
                <Statistic
                  title="Risk Level"
                  value={report.risk_level?.toUpperCase() || 'N/A'}
                  valueStyle={{
                    color: report.risk_level === 'high' ? '#ff4d4f' :
                      report.risk_level === 'medium' ? '#faad14' : '#52c41a',
                    fontSize: '18px',
                    fontWeight: 'bold'
                  }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Risk Score"
                  value={report.risk_score || 0}
                  suffix="/ 100"
                  valueStyle={{
                    fontSize: '18px',
                    color: getRiskColor(report.risk_score || 0)
                  }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Issues Found"
                  value={report.issues?.length || 0}
                  valueStyle={{
                    fontSize: '18px',
                    color: (report.issues?.length || 0) > 0 ? '#ff4d4f' : '#52c41a'
                  }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Scan Time"
                  value={report.scan_time ? `${report.scan_time.toFixed(2)}s` : 'N/A'}
                  valueStyle={{ fontSize: '18px' }}
                />
              </Col>
            </Row>
          </Card>

          {/* Recommendation */}
          {report.recommendation && (
            <Alert
              message="Recommendation"
              description={report.recommendation}
              type={report.risk_level === 'high' ? 'error' : report.risk_level === 'medium' ? 'warning' : 'info'}
              showIcon
              style={{ marginBottom: 16 }}
            />
          )}

          {/* Issues */}
          {report.issues && report.issues.length > 0 && (
            <div>
              <Title level={5} style={{ marginBottom: 12 }}>
                Security Issues ({report.issues.length})
              </Title>
              {report.issues.map((issue, idx) => (
                <Card
                  key={idx}
                  size="small"
                  style={{ marginBottom: 12, borderColor: issue.severity === 'high' ? '#ff4d4f' : issue.severity === 'medium' ? '#faad14' : '#d9d9d9' }}
                  title={
                    <Space>
                      <WarningOutlined style={{ color: issue.severity === 'high' ? '#ff4d4f' : '#faad14' }} />
                      <Text strong>{issue.type || issue.title || `Issue #${idx + 1}`}</Text>
                      <Tag color={issue.severity === 'high' ? 'red' : issue.severity === 'medium' ? 'orange' : 'blue'}>
                        {issue.severity?.toUpperCase() || 'INFO'}
                      </Tag>
                    </Space>
                  }
                >
                  {issue.description && (
                    <Paragraph style={{ marginBottom: 8 }}>{issue.description}</Paragraph>
                  )}
                  {issue.detail && (
                    <pre style={{
                      background: '#f5f5f5',
                      padding: '8px',
                      borderRadius: '4px',
                      fontSize: '12px',
                      margin: 0,
                      overflow: 'auto',
                      maxHeight: '300px',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word'
                    }}>
                      {typeof issue.detail === 'string' ? issue.detail : JSON.stringify(issue.detail, null, 2)}
                    </pre>
                  )}
                  {issue.location && (
                    <div style={{ marginTop: 8 }}>
                      <Text type="secondary" style={{ fontSize: '12px' }}>
                        Location: <Text code style={{ fontSize: '11px' }}>{issue.location}</Text>
                      </Text>
                    </div>
                  )}
                </Card>
              ))}
            </div>
          )}

          {/* No issues */}
          {(!report.issues || report.issues.length === 0) && (
            <Alert
              message="No security issues detected"
              type="success"
              showIcon
            />
          )}
        </div>
      )
    } catch (e) {
      console.error('Failed to parse security scan report:', e)
      return (
        <pre style={{
          background: '#f5f5f5',
          padding: '12px',
          borderRadius: '4px',
          overflow: 'auto',
          maxHeight: '400px',
          fontSize: '12px',
          lineHeight: '1.5',
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-word'
        }}>
          {reportStr}
        </pre>
      )
    }
  }

  if (loading) {
    return (
      <div className="skillguard-detail">
        <div className="loading-container">
          <Spin size="large" tip="Loading skill details..." />
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="skillguard-detail">
        <div className="error-container">
          <Card>
            <Alert
              message="Error"
              description={error}
              type="error"
              showIcon
            />
            <Button
              type="primary"
              onClick={() => navigate(-1)}
              style={{ marginTop: 16 }}
            >
              Back to Skills List
            </Button>
          </Card>
        </div>
      </div>
    )
  }

  const riskScore = skillData?.risk_score || 0

  return (
    <div className="skillguard-detail">
      {/* Header */}
      <div className="detail-header">
        <div className="detail-header-inner">
          <Space align="center">
            <Button
              type="text"
              icon={<ArrowLeftOutlined />}
              onClick={() => navigate(-1)}
              style={{ color: 'white' }}
            >
              Back to Skills
            </Button>
            <Title level={2} style={{ color: 'white', margin: 0 }}>
              <ThunderboltOutlined /> Skill Detection Report
            </Title>
          </Space>
        </div>
      </div>

      <div className="detail-content">
        <Row gutter={[24, 24]}>
          {/* Main Content */}
          <Col xs={24} lg={16}>
            {/* Skill Overview */}
            <Card
              className="overview-card"
              title={
                <Space>
                  <DatabaseOutlined />
                  Skill Overview
                </Space>
              }
            >
              <div className="package-header">
                <div>
                  <Title level={3} style={{ margin: 0, color: '#d97706' }}>
                    {skillData.name}
                  </Title>
                  <Space style={{ marginTop: 8 }} wrap>
                    <Tag color={getFlagColor(skillData.detection_flag)} style={{ fontSize: '14px' }}>
                      {skillData.detection_flag?.toUpperCase() || 'UNKNOWN'}
                    </Tag>
                    {skillData.author && (
                      <Space size={4}>
                        {skillData.author_avatar && (
                          <img
                            src={skillData.author_avatar}
                            alt={skillData.author}
                            style={{ width: 20, height: 20, borderRadius: '50%' }}
                          />
                        )}
                        <Text type="secondary">{skillData.author}</Text>
                      </Space>
                    )}
                  </Space>
                </div>
              </div>

              <Divider />

              <Descriptions column={1} bordered size="small">
                <Descriptions.Item label="Skill ID">
                  <Text code>{skillData.sg_id}</Text>
                </Descriptions.Item>
                {skillData.description && (
                  <Descriptions.Item label="Description">
                    {skillData.description}
                  </Descriptions.Item>
                )}
                {skillData.github_url && (
                  <Descriptions.Item label="GitHub">
                    <a href={skillData.github_url} target="_blank" rel="noopener noreferrer">
                      <GithubOutlined /> {skillData.github_url}
                    </a>
                  </Descriptions.Item>
                )}
                {skillData.path && (
                  <Descriptions.Item label="Path">
                    <Text code style={{ fontSize: '12px' }}>{skillData.path}</Text>
                  </Descriptions.Item>
                )}
                <Descriptions.Item label="Repository Stats">
                  <Space size="large">
                    <Space size={4}>
                      <StarOutlined style={{ color: '#f59e0b' }} />
                      <Text>{skillData.stars || 0} stars</Text>
                    </Space>
                    <Space size={4}>
                      <ForkOutlined />
                      <Text>{skillData.forks || 0} forks</Text>
                    </Space>
                  </Space>
                </Descriptions.Item>
                <Descriptions.Item label="Download Info">
                  <Space size="large">
                    <Space size={4}>
                      <FolderOutlined />
                      <Text>{skillData.file_count || 0} files</Text>
                    </Space>
                    <Space size={4}>
                      <CloudDownloadOutlined />
                      <Text>{formatFileSize(skillData.total_size)}</Text>
                    </Space>
                    <Tag color={skillData.download_status === 'success' ? 'green' : 'orange'}>
                      {skillData.download_status?.toUpperCase() || 'UNKNOWN'}
                    </Tag>
                  </Space>
                </Descriptions.Item>
                <Descriptions.Item label="Discovered">
                  {skillData.discovered_at ? new Date(skillData.discovered_at).toLocaleString() : '-'}
                </Descriptions.Item>
                <Descriptions.Item label="Detected">
                  {skillData.detected_at ? new Date(skillData.detected_at).toLocaleString() : '-'}
                </Descriptions.Item>
              </Descriptions>
            </Card>

            {/* Detection Results */}
            {skillData.tool_details && skillData.tool_details.length > 0 && (
              <Card
                className="section-card"
                title={
                  <Space>
                    <ThunderboltOutlined style={{ fontSize: '18px' }} />
                    <Text strong style={{ fontSize: '16px' }}>Detection Tool Results</Text>
                    <Tag color={skillData.detection_flag === 'malicious' ? 'red' : 'green'}>
                      {skillData.detection_flag?.toUpperCase()}
                    </Tag>
                  </Space>
                }
              >
                {skillData.tool_details.map((tool, index) => (
                  <Card
                    key={index}
                    size="small"
                    style={{ marginBottom: 16 }}
                    title={
                      <Space>
                        {getResultIcon(tool.result)}
                        <Text strong>{tool.tool_name?.toUpperCase()}</Text>
                        <Tag color={getResultColor(tool.result)}>
                          {getResultText(tool.result)}
                        </Tag>
                        {tool.execution_time && (
                          <Text type="secondary" style={{ fontSize: '12px' }}>
                            ({tool.execution_time.toFixed(2)}s)
                          </Text>
                        )}
                      </Space>
                    }
                  >
                    <Descriptions size="small" column={2} bordered style={{ marginBottom: 12 }}>
                      <Descriptions.Item label="Tool">
                        <Text code>{tool.tool_name}</Text>
                      </Descriptions.Item>
                      <Descriptions.Item label="Result">
                        <Tag color={getResultColor(tool.result)}>
                          {getResultText(tool.result)}
                        </Tag>
                      </Descriptions.Item>
                      <Descriptions.Item label="Detection Time">
                        {tool.detection_time ? new Date(tool.detection_time).toLocaleString() : '-'}
                      </Descriptions.Item>
                      <Descriptions.Item label="Execution Time">
                        {tool.execution_time ? `${tool.execution_time.toFixed(2)}s` : '-'}
                      </Descriptions.Item>
                    </Descriptions>

                    {tool.report && (
                      <>
                        <Divider orientation="left">Detection Report</Divider>
                        <div className="tool-report">
                          {tool.tool_name === 'skill_security_scan'
                            ? renderSecurityScanReport(tool.report)
                            : (
                              <pre style={{
                                background: '#f5f5f5',
                                padding: '12px',
                                borderRadius: '4px',
                                overflow: 'auto',
                                maxHeight: '400px',
                                fontSize: '12px',
                                lineHeight: '1.5',
                                whiteSpace: 'pre-wrap',
                                wordBreak: 'break-word'
                              }}>
                                {typeof tool.report === 'string' ? tool.report : JSON.stringify(tool.report, null, 2)}
                              </pre>
                            )
                          }
                        </div>
                      </>
                    )}
                  </Card>
                ))}
              </Card>
            )}
          </Col>

          {/* Sidebar */}
          <Col xs={24} lg={8}>
            {/* Risk Assessment */}
            <Card
              className="risk-card"
              title={
                <Space>
                  <WarningOutlined />
                  Risk Assessment
                </Space>
              }
            >
              <div style={{ textAlign: 'center', marginBottom: 24 }}>
                <Progress
                  type="circle"
                  percent={riskScore}
                  strokeColor={getRiskColor(riskScore)}
                  width={120}
                  format={(percent) => (
                    <div>
                      <div style={{ fontSize: '32px', fontWeight: 'bold' }}>{percent}</div>
                      <div style={{ fontSize: '12px', color: '#8c8c8c' }}>Risk Score</div>
                    </div>
                  )}
                />
              </div>

              <div style={{ textAlign: 'center', marginBottom: 16 }}>
                <Tag color={getRiskLevelColor(riskScore)} style={{ fontSize: '16px', padding: '4px 16px' }}>
                  {getRiskLevel(riskScore)}
                </Tag>
              </div>

              <Divider />

              <Row gutter={[16, 16]}>
                <Col span={12}>
                  <Statistic
                    title="Malicious Tools"
                    value={skillData.malicious_tool_count || 0}
                    prefix={<CloseCircleOutlined />}
                    valueStyle={{ color: '#ff4d4f' }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Benign Tools"
                    value={skillData.benign_tool_count || 0}
                    prefix={<CheckCircleOutlined />}
                    valueStyle={{ color: '#52c41a' }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Total Tools"
                    value={skillData.total_tool_count || 0}
                    prefix={<ThunderboltOutlined />}
                    valueStyle={{ color: '#f59e0b' }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Files"
                    value={skillData.file_count || 0}
                    prefix={<FileTextOutlined />}
                    valueStyle={{ color: '#1890ff' }}
                  />
                </Col>
              </Row>
            </Card>

            {/* Detection Summary */}
            {skillData.detection_results && Object.keys(skillData.detection_results).length > 0 && (
              <Card
                className="summary-card"
                title={
                  <Space>
                    <CodeOutlined />
                    Detection Summary
                  </Space>
                }
              >
                {Object.entries(skillData.detection_results).map(([tool, result]) => (
                  <div key={tool} style={{ marginBottom: 12, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Space>
                      {getResultIcon(result)}
                      <Text strong>{tool.toUpperCase()}</Text>
                    </Space>
                    <Tag color={getResultColor(result)}>
                      {getResultText(result)}
                    </Tag>
                  </div>
                ))}

                {skillData.execution_times && Object.keys(skillData.execution_times).length > 0 && (
                  <>
                    <Divider style={{ margin: '12px 0' }} />
                    <Text type="secondary" style={{ fontSize: '12px' }}>Execution Times:</Text>
                    {Object.entries(skillData.execution_times).map(([tool, time]) => (
                      <div key={tool} style={{ display: 'flex', justifyContent: 'space-between', marginTop: 4 }}>
                        <Text type="secondary" style={{ fontSize: '12px' }}>{tool}</Text>
                        <Text style={{ fontSize: '12px' }}>{time.toFixed(2)}s</Text>
                      </div>
                    ))}
                  </>
                )}
              </Card>
            )}
          </Col>
        </Row>
      </div>
    </div>
  )
}

export default SkillGuardDetail
