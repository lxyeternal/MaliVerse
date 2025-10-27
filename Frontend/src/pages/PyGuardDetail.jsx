import React, { useState, useEffect } from 'react'
import { useParams, useNavigate, useSearchParams } from 'react-router-dom'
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
  Timeline,
  Collapse,
  Statistic,
  Empty
} from 'antd'
import {
  ArrowLeftOutlined,
  BugOutlined,
  SafetyCertificateOutlined,
  ClockCircleOutlined,
  LinkOutlined,
  WarningOutlined,
  CheckCircleOutlined,
  ExclamationCircleOutlined,
  CloseCircleOutlined,
  CodeOutlined,
  DatabaseOutlined,
  ThunderboltOutlined
} from '@ant-design/icons'
import { getPyGuardPackageDetail } from '../services/pyguardApi'
import './PyGuardDetail.css'

const { Title, Text, Paragraph } = Typography
const { Panel } = Collapse

const PyGuardDetail = () => {
  const { packageName, version } = useParams()
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  
  const packageManager = searchParams.get('pm') || 'pypi'
  
  const [packageData, setPackageData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  // Render PyGuard report in formatted way
  const renderPyGuardReport = (reportStr) => {
    try {
      const report = JSON.parse(reportStr)
      
      return (
        <div style={{ padding: '12px' }}>
          {/* Summary */}
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={8}>
                <Statistic
                  title="Risk Level"
                  value={report.risk_level?.toUpperCase() || 'N/A'}
                  valueStyle={{ 
                    color: report.is_malicious ? '#ff4d4f' : '#52c41a',
                    fontSize: '18px'
                  }}
                />
              </Col>
              <Col span={8}>
                <Statistic
                  title="Malicious Files"
                  value={report.malicious_file_count || 0}
                  suffix={`/ ${report.total_files_analyzed || 0}`}
                  valueStyle={{ fontSize: '18px' }}
                />
              </Col>
              <Col span={8}>
                <Statistic
                  title="Analysis Time"
                  value={(report.total_analysis_time || 0).toFixed(2)}
                  suffix="s"
                  valueStyle={{ fontSize: '18px' }}
                />
              </Col>
            </Row>
          </Card>

          {/* Malicious Files */}
          {report.malicious_files && report.malicious_files.length > 0 && (
            <div>
              <Title level={5} style={{ marginTop: 16, marginBottom: 12 }}>
                Malicious Files ({report.malicious_files.length})
              </Title>
              {report.malicious_files.map((file, fileIdx) => (
                <Card 
                  key={fileIdx} 
                  size="small" 
                  style={{ marginBottom: 12 }}
                  title={
                    <Space>
                      <WarningOutlined style={{ color: '#ff4d4f' }} />
                      <Text code style={{ fontSize: '12px' }}>{file.file_path?.split('/').pop()}</Text>
                      <Tag color="orange">{file.priority}</Tag>
                    </Space>
                  }
                >
                  <Descriptions size="small" column={2} bordered>
                    <Descriptions.Item label="File Type" span={1}>
                      <Tag>{file.file_type}</Tag>
                    </Descriptions.Item>
                    <Descriptions.Item label="Max Risk" span={1}>
                      <Tag color={file.max_risk_level === 'high' ? 'red' : file.max_risk_level === 'medium' ? 'orange' : 'blue'}>
                        {file.max_risk_level?.toUpperCase()}
                      </Tag>
                    </Descriptions.Item>
                    <Descriptions.Item label="Confidence" span={1}>
                      <Progress 
                        percent={Math.round((file.max_confidence || 0) * 100)} 
                        size="small" 
                        status={file.max_confidence > 0.7 ? 'exception' : 'normal'}
                      />
                    </Descriptions.Item>
                    <Descriptions.Item label="Malicious Slices" span={1}>
                      {file.malicious_slice_count} / {file.slice_count}
                    </Descriptions.Item>
                  </Descriptions>

                  {/* Malicious Slices */}
                  {file.malicious_slices && file.malicious_slices.length > 0 && (
                    <Collapse 
                      size="small" 
                      style={{ marginTop: 12 }}
                      items={file.malicious_slices.map((slice, sliceIdx) => ({
                        key: sliceIdx,
                        label: (
                          <Space>
                            <Text strong>{slice.slice_id}</Text>
                            <Tag color={slice.risk_level === 'high' ? 'red' : slice.risk_level === 'medium' ? 'orange' : 'blue'}>
                              {slice.risk_level}
                            </Tag>
                            <Text type="secondary" style={{ fontSize: '12px' }}>
                              Confidence: {Math.round((slice.confidence || 0) * 100)}%
                            </Text>
                          </Space>
                        ),
                        children: (
                          <div>
                            <Paragraph style={{ marginBottom: 12 }}>
                              <Text strong>Explanation:</Text>
                              <br />
                              <Text>{slice.explanation}</Text>
                            </Paragraph>
                            
                            {slice.matched_patterns && slice.matched_patterns.length > 0 && (
                              <div style={{ marginBottom: 12 }}>
                                <Text strong>Matched Patterns ({slice.matched_patterns.length}):</Text>
                                <div style={{ marginTop: 8 }}>
                                  {slice.matched_patterns.slice(0, 3).map((pattern, patternIdx) => (
                                    <div key={patternIdx} style={{ marginBottom: 4 }}>
                                      <Text code style={{ fontSize: '11px' }}>
                                        {pattern.join(' → ')}
                                      </Text>
                                    </div>
                                  ))}
                                  {slice.matched_patterns.length > 3 && (
                                    <Text type="secondary" style={{ fontSize: '12px' }}>
                                      ... and {slice.matched_patterns.length - 3} more patterns
                                    </Text>
                                  )}
                                </div>
                              </div>
                            )}
                          </div>
                        )
                      }))}
                    />
                  )}
                </Card>
              ))}
            </div>
          )}

          {/* No malicious files */}
          {(!report.malicious_files || report.malicious_files.length === 0) && (
            <Empty 
              description="No malicious files detected" 
              image={Empty.PRESENTED_IMAGE_SIMPLE}
            />
          )}
        </div>
      )
    } catch (e) {
      console.error('Failed to parse PyGuard report:', e)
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

  useEffect(() => {
    fetchPackageDetail()
  }, [packageName, version, packageManager])

  const fetchPackageDetail = async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await getPyGuardPackageDetail(packageName, version, packageManager)
      setPackageData(data)
    } catch (err) {
      console.error('Failed to fetch package detail:', err)
      setError(err.message || 'Failed to load package details')
    } finally {
      setLoading(false)
    }
  }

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

  // Get tool result icon
  const getToolResultIcon = (result) => {
    if (result === 1) return <BugOutlined style={{ color: '#ff4d4f' }} />
    if (result === 0) return <SafetyCertificateOutlined style={{ color: '#52c41a' }} />
    if (result === -1) return <ClockCircleOutlined style={{ color: '#faad14' }} />
    return <ExclamationCircleOutlined style={{ color: '#8c8c8c' }} />
  }

  // Get tool result text
  const getToolResultText = (result) => {
    if (result === 1) return 'Malicious'
    if (result === 0) return 'Benign'
    if (result === -1) return 'Timeout'
    return 'Error'
  }

  // Get tool result color
  const getToolResultColor = (result) => {
    if (result === 1) return 'red'
    if (result === 0) return 'green'
    if (result === -1) return 'orange'
    return 'default'
  }

  // Format tool name for display
  const formatToolName = (toolName) => {
    const nameMap = {
      'pyguard': 'PYGUARD',
      'bandit4mal': 'BANDIT4MAL',
      'pypiwarehouse': 'PyPI WAREHOUSE',
      'ossgadget': 'OSSGADGET',
      'guarddog': 'GUARDDOG'
    }
    return nameMap[toolName] || toolName.toUpperCase()
  }

  if (loading) {
    return (
      <div className="pyguard-detail">
        <div className="loading-container">
          <Spin size="large" tip="Loading package details..." />
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="pyguard-detail">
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
              onClick={() => navigate('/pyguard')}
              style={{ marginTop: 16 }}
            >
              Back to Package List
            </Button>
          </Card>
        </div>
      </div>
    )
  }

  return (
    <div className="pyguard-detail">
      {/* Header */}
      <div className="detail-header">
        <Space align="center">
          <Button
            type="text"
            icon={<ArrowLeftOutlined />}
            onClick={() => navigate('/pyguard')}
            style={{ color: 'white' }}
          >
            Back to Packages
          </Button>
          <Title level={2} style={{ color: 'white', margin: 0 }}>
            🔍 Package Detection Report
          </Title>
        </Space>
      </div>

      <div className="detail-content">
        <Row gutter={[24, 24]}>
          {/* Main Content */}
          <Col xs={24} lg={16}>
            {/* Package Overview */}
            <Card 
              className="overview-card"
              title={
                <Space>
                  <DatabaseOutlined />
                  Package Overview
                </Space>
              }
            >
              <div className="package-header">
                <div>
                  <Title level={3} style={{ margin: 0, color: '#1890ff' }}>
                    {packageData.package_name}
                  </Title>
                  <Space style={{ marginTop: 8 }}>
                    <Tag style={{ fontFamily: 'Monaco, monospace', fontSize: '14px' }}>
                      {packageData.version}
                    </Tag>
                    <Tag color="blue" style={{ fontSize: '14px' }}>
                      {packageData.package_manager?.toUpperCase()}
                    </Tag>
                    <Tag color={getFlagColor(packageData.detection_flag)} style={{ fontSize: '14px' }}>
                      {packageData.detection_flag?.toUpperCase()}
                    </Tag>
                  </Space>
                </div>
              </div>

              <Divider />

              <Descriptions column={1} bordered size="small">
                <Descriptions.Item label="Package ID">
                  <Text code>{packageData.id}</Text>
                </Descriptions.Item>
                {packageData.author && (
                  <Descriptions.Item label="Author">
                    {packageData.author}
                  </Descriptions.Item>
                )}
                {packageData.description && (
                  <Descriptions.Item label="Description">
                    {packageData.description}
                  </Descriptions.Item>
                )}
                {packageData.download_link && (
                  <Descriptions.Item label="Download Link">
                    <a href={packageData.download_link} target="_blank" rel="noopener noreferrer">
                      <LinkOutlined /> View Package
                    </a>
                  </Descriptions.Item>
                )}
                {packageData.publish_time && (
                  <Descriptions.Item label="Publish Time">
                    {new Date(packageData.publish_time).toLocaleString()}
                  </Descriptions.Item>
                )}
                <Descriptions.Item label="Download Time">
                  {new Date(packageData.download_time).toLocaleString()}
                </Descriptions.Item>
                <Descriptions.Item label="Detection Time">
                  {new Date(packageData.detection_time).toLocaleString()}
                </Descriptions.Item>
                <Descriptions.Item label="Detection Source">
                  <Tag color="purple">{packageData.detection_source}</Tag>
                </Descriptions.Item>
              </Descriptions>
            </Card>

            {/* Tool Detection Results */}
            <Card
              className="section-card"
              title={
                <Space>
                  <ThunderboltOutlined />
                  Detection Tool Results
                </Space>
              }
            >
              {packageData.tool_details && packageData.tool_details.length > 0 ? (
                <Collapse accordion>
                  {packageData.tool_details.map((tool, index) => (
                    <Panel
                      key={index}
                      header={
                        <Space>
                          {getToolResultIcon(tool.result)}
                          <Text strong>{formatToolName(tool.tool_name)}</Text>
                          <Tag color={getToolResultColor(tool.result)}>
                            {getToolResultText(tool.result)}
                          </Tag>
                          {packageData.execution_times && packageData.execution_times[tool.tool_name] && (
                            <Text type="secondary" style={{ fontSize: '12px' }}>
                              ({packageData.execution_times[tool.tool_name].toFixed(2)}s)
                            </Text>
                          )}
                        </Space>
                      }
                    >
                      <Descriptions column={1} size="small" bordered>
                        <Descriptions.Item label="Tool Name">
                          <Text code>{tool.tool_name}</Text>
                        </Descriptions.Item>
                        <Descriptions.Item label="Result">
                          <Tag color={getToolResultColor(tool.result)}>
                            {getToolResultText(tool.result)}
                          </Tag>
                        </Descriptions.Item>
                        <Descriptions.Item label="Detection Time">
                          {new Date(tool.detection_time).toLocaleString()}
                        </Descriptions.Item>
                      </Descriptions>
                      
                      {tool.report && (
                        <>
                          <Divider orientation="left">Report</Divider>
                          <div className="tool-report">
                            {tool.tool_name === 'pyguard' ? (
                              renderPyGuardReport(tool.report)
                            ) : (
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
                                {tool.report}
                              </pre>
                            )}
                          </div>
                        </>
                      )}
                    </Panel>
                  ))}
                </Collapse>
              ) : (
                <Empty description="No tool detection results available" />
              )}
            </Card>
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
                  percent={packageData.risk_score}
                  strokeColor={getRiskColor(packageData.risk_score)}
                  width={120}
                  format={(percent) => (
                    <div>
                      <div style={{ fontSize: '32px', fontWeight: 'bold' }}>{percent}</div>
                      <div style={{ fontSize: '12px', color: '#8c8c8c' }}>Risk Score</div>
                    </div>
                  )}
                />
              </div>

              <Divider />

              <Row gutter={[16, 16]}>
                <Col span={12}>
                  <Statistic
                    title="Malicious"
                    value={packageData.malicious_tool_count}
                    prefix={<BugOutlined />}
                    valueStyle={{ color: '#ff4d4f' }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Benign"
                    value={packageData.benign_tool_count}
                    prefix={<SafetyCertificateOutlined />}
                    valueStyle={{ color: '#52c41a' }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Timeout"
                    value={packageData.timeout_tool_count || 0}
                    prefix={<ClockCircleOutlined />}
                    valueStyle={{ color: '#faad14' }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                    title="Error"
                    value={packageData.error_tool_count || 0}
                    prefix={<ExclamationCircleOutlined />}
                    valueStyle={{ color: '#8c8c8c' }}
                  />
                </Col>
              </Row>
            </Card>

            {/* Detection Summary */}
            {packageData.detection_results && (
              <Card
                className="summary-card"
                title={
                  <Space>
                    <CodeOutlined />
                    Detection Summary
                  </Space>
                }
              >
                <Timeline>
                  {Object.entries(packageData.detection_results).map(([tool, result]) => (
                    <Timeline.Item
                      key={tool}
                      dot={getToolResultIcon(result)}
                      color={result === 1 ? 'red' : result === 0 ? 'green' : 'gray'}
                    >
                      <Space direction="vertical" size={0}>
                        <Text strong>{formatToolName(tool)}</Text>
                        <Tag color={getToolResultColor(result)} size="small">
                          {getToolResultText(result)}
                        </Tag>
                        {packageData.execution_times && packageData.execution_times[tool] && (
                          <Text type="secondary" style={{ fontSize: '12px' }}>
                            Execution time: {packageData.execution_times[tool].toFixed(2)}s
                          </Text>
                        )}
                      </Space>
                    </Timeline.Item>
                  ))}
                </Timeline>
              </Card>
            )}
          </Col>
        </Row>
      </div>
    </div>
  )
}

export default PyGuardDetail

