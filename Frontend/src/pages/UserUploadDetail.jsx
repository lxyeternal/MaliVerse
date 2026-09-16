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
  WarningOutlined,
  CheckCircleOutlined,
  ExclamationCircleOutlined,
  CodeOutlined,
  DatabaseOutlined,
  ThunderboltOutlined,
  FileTextOutlined,
  UserOutlined,
  SyncOutlined,
  ReloadOutlined
} from '@ant-design/icons'
import { useAuth } from '../context/AuthContext.jsx'
import { getUploadDetail } from '../services/userDetectApi'
import StaticDetectorPanel from '../components/StaticDetectorPanel'
import './UserUploadDetail.css'

const { Title, Text, Paragraph } = Typography
const { Panel } = Collapse

const UserUploadDetail = () => {
  const { uploadId } = useParams()
  const navigate = useNavigate()
  const { isAuthenticated, loading: authLoading, token } = useAuth()

  const [uploadData, setUploadData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [refreshing, setRefreshing] = useState(false)

  // Fetch upload detail
  const fetchUploadDetail = async (showSpinner = true) => {
    if (showSpinner) setLoading(true)
    else setRefreshing(true)
    setError(null)

    try {
      const data = await getUploadDetail(uploadId)

      // Normalize data from API response
      // API returns: upload_id, package_version, details, detection_results (at root)
      // We transform to a consistent format
      const normalizedData = {
        ...data,
        id: data.upload_id || data.id,
        version: data.package_version || data.version,
        upload_time: data.uploaded_at || data.upload_time,
        detection_time: data.completed_at || data.detection_time,
        is_malicious: data.detection_flag === 'malicious',
        // Build detection_details from API response
        detection_details: {
          detection_results: data.detection_results || {},
          tool_details: (data.details || []).map(d => ({
            tool_name: d.tool_name,
            result: d.result,
            report: d.report,
            detection_time: d.detection_time || data.completed_at,
            execution_time: d.execution_time
          })),
          execution_times: (data.details || []).reduce((acc, d) => {
            acc[d.tool_name] = d.execution_time || 0
            return acc
          }, {})
        }
      }

      setUploadData(normalizedData)

      // Auto-refresh if still processing
      if (data.status === 'processing' || data.status === 'pending') {
        setTimeout(() => fetchUploadDetail(false), 5000)
      }
    } catch (err) {
      console.error('Failed to fetch upload detail:', err)
      setError(err.message || 'Failed to load upload details')
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }

  useEffect(() => {
    if ((isAuthenticated || token) && uploadId) {
      fetchUploadDetail()
    }
  }, [uploadId, isAuthenticated, token])

  // Render tool reports (same as PyGuardDetail)
  const renderGuarddogReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />

    try {
      // GuardDog >= 3.x emits machine-readable JSON (issues / risk_score / per-rule matches);
      // older records keep the legacy human-readable text handled below.
      if (reportStr.trim().startsWith('{')) {
        const data = JSON.parse(reportStr)
        const issues = data.issues || 0
        const rs = data.risk_score || {}
        const findings = Object.entries(data.results || {}).filter(([, v]) =>
          Array.isArray(v) ? v.length > 0 : (v && typeof v === 'object' && Object.keys(v).length > 0)
        )
        const benign = issues === 0 && findings.length === 0
        return (
          <div style={{ padding: '12px' }}>
            <Alert
              message={benign ? 'No risks detected' : `Found ${issues} issue(s) across ${findings.length} rule(s)`}
              description={rs.score !== undefined ? `Risk score: ${rs.score}/10${rs.label ? ` (${rs.label})` : ''}` : null}
              type={benign ? 'success' : 'error'}
              showIcon
              style={{ marginBottom: 16 }}
            />
            {findings.map(([rule, matches], idx) => {
              const list = Array.isArray(matches) ? matches : [matches]
              return (
                <Card key={idx} size="small" style={{ marginBottom: 12 }} title={
                  <Space>
                    <WarningOutlined style={{ color: '#ff4d4f' }} />
                    <Text strong>{rule}</Text>
                    <Tag color="red">{list.length} match{list.length > 1 ? 'es' : ''}</Tag>
                  </Space>
                }>
                  <ul style={{ margin: 0, paddingLeft: 20 }}>
                    {list.map((m, i) => (
                      <li key={i} style={{ marginBottom: 8 }}>
                        <Text style={{ fontSize: '12px' }}>
                          {(m && m.message) || ''}{m && m.location ? ` — ${m.location}` : ''}
                        </Text>
                        {m && m.code ? (
                          <pre style={{ background: '#f5f5f5', padding: '8px', borderRadius: '4px', overflow: 'auto', maxHeight: '120px', fontSize: '11px', whiteSpace: 'pre-wrap', wordBreak: 'break-word', marginTop: 4 }}>{String(m.code).substring(0, 400)}</pre>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </Card>
              )
            })}
          </div>
        )
      }

      const lines = reportStr.trim().split('\n')
      const indicators = []
      let currentIndicator = null

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]
        const indicatorMatch = line.match(/^([a-z-]+):\s+found\s+(\d+)\s+source code match/i)
        if (indicatorMatch) {
          if (currentIndicator) {
            indicators.push(currentIndicator)
          }
          currentIndicator = {
            name: indicatorMatch[1],
            count: parseInt(indicatorMatch[2]),
            details: []
          }
        } else if (currentIndicator && line.trim().startsWith('*')) {
          currentIndicator.details.push(line.trim().substring(1).trim())
        }
      }

      if (currentIndicator) {
        indicators.push(currentIndicator)
      }

      if (indicators.length === 0) {
        const firstLine = lines[0]
        if (firstLine && firstLine.includes('potentially malicious indicators')) {
          return (
            <Alert
              message="Guarddog Detection"
              description={firstLine}
              type="warning"
              showIcon
            />
          )
        }
        return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
      }

      return (
        <div style={{ padding: '12px' }}>
          <Alert
            message={`Found ${indicators.length} malicious indicator(s)`}
            type="error"
            showIcon
            style={{ marginBottom: 16 }}
          />
          {indicators.map((indicator, idx) => (
            <Card key={idx} size="small" style={{ marginBottom: 12 }} title={
              <Space>
                <WarningOutlined style={{ color: '#ff4d4f' }} />
                <Text strong>{indicator.name}</Text>
                <Tag color="red">{indicator.count} match{indicator.count > 1 ? 'es' : ''}</Tag>
              </Space>
            }>
              {indicator.details.length > 0 ? (
                <ul style={{ margin: 0, paddingLeft: 20 }}>
                  {indicator.details.map((detail, detailIdx) => (
                    <li key={detailIdx} style={{ marginBottom: 8 }}>
                      <Text style={{ fontSize: '12px' }}>{detail}</Text>
                    </li>
                  ))}
                </ul>
              ) : null}
            </Card>
          ))}
        </div>
      )
    } catch (e) {
      return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  const renderBanditReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />

    try {
      const lines = reportStr.trim().split('\n')
      const issues = []
      let currentIssue = null

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]

        if (line.startsWith('>> Issue:')) {
          if (currentIssue) {
            issues.push(currentIssue)
          }
          const issueMatch = line.match(/\[([^\]]+)\]\s+(.+)/)
          currentIssue = {
            id: issueMatch ? issueMatch[1] : 'Unknown',
            name: issueMatch ? issueMatch[2] : 'Unknown',
            severity: '',
            confidence: '',
            location: '',
            moreInfo: '',
            code: []
          }
        } else if (currentIssue) {
          if (line.includes('Severity:')) {
            const match = line.match(/Severity:\s+(\w+)\s+Confidence:\s+(\w+)/)
            if (match) {
              currentIssue.severity = match[1]
              currentIssue.confidence = match[2]
            }
          } else if (line.includes('Location:')) {
            currentIssue.location = line.split('Location:')[1]?.trim() || ''
          } else if (line.includes('More Info:')) {
            currentIssue.moreInfo = line.split('More Info:')[1]?.trim() || ''
          } else if (line.match(/^\d+\s+/) && !line.startsWith('--')) {
            currentIssue.code.push(line)
          }
        }
      }

      if (currentIssue) {
        issues.push(currentIssue)
      }

      if (issues.length === 0) {
        return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
      }

      const getSeverityColor = (severity) => {
        if (severity === 'High') return 'red'
        if (severity === 'Medium') return 'orange'
        return 'blue'
      }

      return (
        <div style={{ padding: '12px' }}>
          <Alert
            message={`Found ${issues.length} issue(s)`}
            type="warning"
            showIcon
            style={{ marginBottom: 16 }}
          />
          {issues.map((issue, idx) => (
            <Card key={idx} size="small" style={{ marginBottom: 12 }} title={
              <Space>
                <BugOutlined style={{ color: '#ff4d4f' }} />
                <Text code>{issue.id}</Text>
                <Tag color={getSeverityColor(issue.severity)}>{issue.severity}</Tag>
              </Space>
            }>
              <Descriptions size="small" column={1} bordered style={{ marginBottom: 8 }}>
                <Descriptions.Item label="Issue">{issue.name}</Descriptions.Item>
                <Descriptions.Item label="Severity">
                  <Space>
                    <Tag color={getSeverityColor(issue.severity)}>{issue.severity}</Tag>
                    <Tag>{issue.confidence} Confidence</Tag>
                  </Space>
                </Descriptions.Item>
                {issue.location && <Descriptions.Item label="Location"><Text code style={{ fontSize: '11px' }}>{issue.location}</Text></Descriptions.Item>}
              </Descriptions>
              {issue.code.length > 0 && (
                <pre style={{ background: '#f5f5f5', padding: '8px', borderRadius: '4px', fontSize: '11px', margin: 0, overflow: 'auto' }}>
                  {issue.code.join('\n')}
                </pre>
              )}
            </Card>
          ))}
        </div>
      )
    } catch (e) {
      return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  // ==================== Skill Detection Report Renderers ====================

  const getRiskColor = (score) => {
    if (score >= 60) return '#ff4d4f'
    if (score >= 40) return '#faad14'
    if (score >= 20) return '#1890ff'
    return '#52c41a'
  }

  const renderSecurityScanReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') {
      return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    }
    try {
      const report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr
      return (
        <div style={{ padding: '12px' }}>
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={6}>
                <Statistic
                  title="Risk Level"
                  value={report.risk_level?.toUpperCase() || 'N/A'}
                  valueStyle={{
                    color: report.risk_level === 'high' ? '#ff4d4f' : report.risk_level === 'medium' ? '#faad14' : '#52c41a',
                    fontSize: '18px', fontWeight: 'bold'
                  }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Risk Score"
                  value={report.risk_score || 0}
                  suffix="/ 100"
                  valueStyle={{ fontSize: '18px', color: getRiskColor(report.risk_score || 0) }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Issues Found"
                  value={report.issues?.length || 0}
                  valueStyle={{ fontSize: '18px', color: (report.issues?.length || 0) > 0 ? '#ff4d4f' : '#52c41a' }}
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
          {report.recommendation && (
            <Alert
              message="Recommendation"
              description={report.recommendation}
              type={report.risk_level === 'high' ? 'error' : report.risk_level === 'medium' ? 'warning' : 'info'}
              showIcon
              style={{ marginBottom: 16 }}
            />
          )}
          {report.issues && report.issues.length > 0 && (
            <div>
              <Title level={5} style={{ marginBottom: 12 }}>Security Issues ({report.issues.length})</Title>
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
                  {issue.description && <Paragraph style={{ marginBottom: 8 }}>{issue.description}</Paragraph>}
                  {issue.detail && (
                    <pre style={{ background: '#f5f5f5', padding: '8px', borderRadius: '4px', fontSize: '12px', margin: 0, overflow: 'auto', maxHeight: '300px', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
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
          {(!report.issues || report.issues.length === 0) && (
            <Alert message="No security issues detected" type="success" showIcon />
          )}
        </div>
      )
    } catch (e) {
      return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  const renderLLMGuardReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') {
      return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    }
    try {
      const report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr
      const riskLevelColor = { critical: '#ff4d4f', high: '#ff4d4f', medium: '#faad14', low: '#1890ff', safe: '#52c41a' }
      return (
        <div style={{ padding: '12px' }}>
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={6}>
                <Statistic
                  title="Risk Level"
                  value={report.risk_level?.toUpperCase() || 'N/A'}
                  valueStyle={{ color: riskLevelColor[report.risk_level] || '#52c41a', fontSize: '18px', fontWeight: 'bold' }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Risk Score"
                  value={report.risk_score != null ? (report.risk_score * 100).toFixed(0) : 0}
                  suffix="/ 100"
                  valueStyle={{ fontSize: '18px', color: getRiskColor((report.risk_score || 0) * 100) }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Issues Found"
                  value={report.issues?.length || 0}
                  valueStyle={{ fontSize: '18px', color: (report.issues?.length || 0) > 0 ? '#ff4d4f' : '#52c41a' }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Scan Time"
                  value={report.scan_time_ms != null ? `${(report.scan_time_ms / 1000).toFixed(2)}s` : 'N/A'}
                  valueStyle={{ fontSize: '18px' }}
                />
              </Col>
            </Row>
          </Card>
          {report.is_safe === true && (
            <Alert message="No security issues detected" type="success" showIcon style={{ marginBottom: 16 }} />
          )}
          {report.is_safe === false && (
            <Alert
              message="Malicious content detected"
              description={`LLM Guard identified ${report.issues?.length || 0} security issue(s) in this skill.`}
              type="error" showIcon style={{ marginBottom: 16 }}
            />
          )}
          {report.issues && report.issues.length > 0 && (
            <div>
              <Title level={5} style={{ marginBottom: 12 }}>Security Issues ({report.issues.length})</Title>
              {report.issues.map((issue, idx) => (
                <Card
                  key={idx}
                  size="small"
                  style={{ marginBottom: 12, borderColor: issue.risk_score >= 0.7 ? '#ff4d4f' : '#faad14' }}
                  title={
                    <Space>
                      <WarningOutlined style={{ color: issue.risk_score >= 0.7 ? '#ff4d4f' : '#faad14' }} />
                      <Text strong>{issue.scanner?.replace(/_/g, ' ').toUpperCase() || `Issue #${idx + 1}`}</Text>
                      <Tag color={issue.risk_score >= 0.7 ? 'red' : 'orange'}>Score: {(issue.risk_score * 100).toFixed(0)}</Tag>
                    </Space>
                  }
                >
                  {issue.source && (
                    <div style={{ marginBottom: 8 }}>
                      <Text type="secondary" style={{ fontSize: '12px' }}>
                        Source: <Text code style={{ fontSize: '11px' }}>{issue.source}</Text>
                      </Text>
                    </div>
                  )}
                  {issue.snippet && (
                    <pre style={{ background: '#f5f5f5', color: '#333', padding: '8px', borderRadius: '4px', fontSize: '12px', margin: 0, overflow: 'auto', maxHeight: '200px', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                      {issue.snippet}
                    </pre>
                  )}
                </Card>
              ))}
            </div>
          )}
        </div>
      )
    } catch (e) {
      return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  const renderSkillGuardScanReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') {
      return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    }
    try {
      const report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr
      const riskColors = { CRITICAL: '#ff4d4f', HIGH: '#ff4d4f', MEDIUM: '#faad14', LOW: '#1890ff', SAFE: '#52c41a' }
      const severityTagColor = (sev) => {
        const s = (sev || '').toUpperCase()
        if (s === 'CRITICAL') return 'red'
        if (s === 'HIGH') return 'volcano'
        if (s === 'MEDIUM') return 'orange'
        if (s === 'LOW') return 'blue'
        return 'default'
      }
      const isAgentFormat = report.verdict !== undefined
      if (isAgentFormat) {
        const riskLevel = (report.risk_level || 'SAFE').toUpperCase()
        const verdict = report.verdict || 'unknown'
        const findings = report.findings || []
        const reasoning = report.reasoning || ''
        const attackPatterns = report.attack_patterns || []
        const verdictColor = verdict === 'malicious' ? 'red' : verdict === 'suspicious' ? 'orange' : 'green'
        return (
          <div style={{ padding: '12px' }}>
            <Card size="small" style={{ marginBottom: 16 }}>
              <Row gutter={[16, 16]}>
                <Col span={6}><Statistic title="Risk Level" value={riskLevel} valueStyle={{ color: riskColors[riskLevel] || '#52c41a', fontSize: '18px', fontWeight: 'bold' }} /></Col>
                <Col span={6}><Statistic title="Risk Score" value={report.risk_score || 0} suffix="/ 100" valueStyle={{ fontSize: '18px', color: getRiskColor(report.risk_score || 0) }} /></Col>
                <Col span={6}><Statistic title="Verdict" value={verdict.toUpperCase()} valueStyle={{ fontSize: '18px', color: verdictColor === 'red' ? '#ff4d4f' : verdictColor === 'orange' ? '#faad14' : '#52c41a' }} /></Col>
                <Col span={6}><Statistic title="Findings" value={findings.length} valueStyle={{ fontSize: '18px', color: findings.length > 0 ? '#ff4d4f' : '#52c41a' }} /></Col>
              </Row>
            </Card>
            {report.is_safe === true && <Alert message="No security issues detected" type="success" showIcon style={{ marginBottom: 16 }} />}
            {report.is_safe === false && <Alert message="Security threats detected" description={report.summary || `Found ${findings.length} issue(s)`} type="error" showIcon style={{ marginBottom: 16 }} />}
            {findings.length > 0 && (
              <Card size="small" style={{ marginBottom: 16, borderColor: '#ff4d4f' }} title={<Space><Tag color="red">FINDINGS</Tag><Text strong>{findings.length} issue(s) detected</Text></Space>}>
                {findings.map((finding, idx) => (
                  <Card key={idx} size="small" style={{ marginBottom: idx < findings.length - 1 ? 10 : 0, borderLeft: `3px solid ${riskColors[(finding.severity || '').toUpperCase()] || '#d9d9d9'}` }}>
                    <Space style={{ marginBottom: 6 }} wrap>
                      <Tag color={severityTagColor(finding.severity)}>{(finding.severity || 'INFO').toUpperCase()}</Tag>
                      {finding.category && <Tag color="purple">{finding.category}</Tag>}
                      {finding.type && <Tag>{finding.type}</Tag>}
                      {finding.source && <Text code style={{ fontSize: '11px' }}>{finding.source}</Text>}
                    </Space>
                    <Paragraph style={{ margin: '6px 0 0 0', fontSize: '13px' }}>{finding.description}</Paragraph>
                    {finding.evidence && (
                      <pre style={{ background: '#fff2f0', color: '#333', padding: '8px', borderRadius: '4px', fontSize: '12px', margin: '8px 0 0 0', overflow: 'auto', maxHeight: '150px', whiteSpace: 'pre-wrap', wordBreak: 'break-word', borderLeft: '3px solid #ff4d4f' }}>
                        {finding.evidence}
                      </pre>
                    )}
                  </Card>
                ))}
              </Card>
            )}
            {attackPatterns.length > 0 && (
              <Card size="small" style={{ marginBottom: 16 }} title={<Space><Tag color="volcano">ATTACK PATTERNS</Tag><Text strong>{attackPatterns.length} pattern(s) matched</Text></Space>}>
                {attackPatterns.map((pattern, idx) => (
                  <div key={idx} style={{ marginBottom: idx < attackPatterns.length - 1 ? 12 : 0 }}>
                    <Space><Text strong>{pattern.pattern_name}</Text>{pattern.cross_layer && <Tag color="magenta">CROSS-LAYER</Tag>}</Space>
                    <Paragraph type="secondary" style={{ margin: '4px 0 0 0', fontSize: '13px' }}>{pattern.description}</Paragraph>
                  </div>
                ))}
              </Card>
            )}
            {reasoning && (
              <Card size="small" title={<Text strong>Analysis Reasoning</Text>}>
                <Paragraph style={{ fontSize: '13px', whiteSpace: 'pre-wrap' }}>{reasoning}</Paragraph>
              </Card>
            )}
          </div>
        )
      }
      // Legacy format
      const riskLevel = report.risk_level || 'SAFE'
      const lineA = report.prompt_injection || {}
      const lineB = report.malicious_code || {}
      const lineAFindings = lineA.findings || []
      const lineBFindings = lineB.findings || []
      return (
        <div style={{ padding: '12px' }}>
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={6}><Statistic title="Risk Level" value={riskLevel} valueStyle={{ color: riskColors[riskLevel] || '#52c41a', fontSize: '18px', fontWeight: 'bold' }} /></Col>
              <Col span={6}><Statistic title="Risk Score" value={report.risk_score || 0} suffix="/ 100" valueStyle={{ fontSize: '18px', color: getRiskColor(report.risk_score || 0) }} /></Col>
              <Col span={6}><Statistic title="Findings" value={report.findings_count || 0} valueStyle={{ fontSize: '18px', color: (report.findings_count || 0) > 0 ? '#ff4d4f' : '#52c41a' }} /></Col>
              <Col span={6}><Statistic title="Files Scanned" value={(lineA.files_scanned?.length || 0) + (lineB.files_scanned?.length || 0)} valueStyle={{ fontSize: '18px' }} /></Col>
            </Row>
          </Card>
          {report.is_safe === true && <Alert message="No security issues detected" type="success" showIcon style={{ marginBottom: 16 }} />}
          {report.is_safe === false && <Alert message="Security threats detected" description={report.summary || `Found ${report.findings_count || 0} issue(s)`} type="error" showIcon style={{ marginBottom: 16 }} />}
          <Card size="small" style={{ marginBottom: 16, borderColor: lineAFindings.length > 0 ? '#ff4d4f' : '#d9d9d9' }}
            title={<Space><Tag color={lineAFindings.length > 0 ? 'red' : 'green'}>{lineAFindings.length > 0 ? 'THREATS FOUND' : 'CLEAN'}</Tag><Text strong>Line A: Prompt Injection Scan</Text></Space>}>
            {lineAFindings.length === 0 ? <Text type="secondary">No prompt injection threats detected.</Text> :
              lineAFindings.map((finding, idx) => (
                <Card key={idx} size="small" style={{ marginBottom: idx < lineAFindings.length - 1 ? 10 : 0, borderLeft: `3px solid ${riskColors[(finding.severity || '').toUpperCase()] || '#d9d9d9'}` }}>
                  <Space style={{ marginBottom: 6 }}><Tag color={severityTagColor(finding.severity)}>{(finding.severity || 'INFO').toUpperCase()}</Tag><Tag>{finding.category || 'UNKNOWN'}</Tag>{finding.file && <Text code style={{ fontSize: '11px' }}>{finding.file}</Text>}</Space>
                  <Paragraph style={{ margin: '6px 0 0 0', fontSize: '13px' }}>{finding.description}</Paragraph>
                  {finding.evidence && (<pre style={{ background: '#fff2f0', color: '#333', padding: '8px', borderRadius: '4px', fontSize: '12px', margin: '8px 0 0 0', overflow: 'auto', maxHeight: '150px', whiteSpace: 'pre-wrap', wordBreak: 'break-word', borderLeft: '3px solid #ff4d4f' }}>{finding.evidence}</pre>)}
                </Card>
              ))}
          </Card>
          <Card size="small" style={{ borderColor: lineBFindings.length > 0 ? '#ff4d4f' : '#d9d9d9' }}
            title={<Space><Tag color={lineBFindings.length > 0 ? 'red' : 'green'}>{lineBFindings.length > 0 ? 'THREATS FOUND' : 'CLEAN'}</Tag><Text strong>Line B: Malicious Code Scan</Text></Space>}>
            {lineBFindings.length === 0 ? <Text type="secondary">No malicious code patterns detected.</Text> :
              lineBFindings.map((finding, idx) => (
                <Card key={idx} size="small" style={{ marginBottom: idx < lineBFindings.length - 1 ? 10 : 0, borderLeft: `3px solid ${riskColors[(finding.severity || '').toUpperCase()] || '#d9d9d9'}` }}>
                  <Space style={{ marginBottom: 6 }}><Tag color={severityTagColor(finding.severity)}>{(finding.severity || 'INFO').toUpperCase()}</Tag><Tag color="purple">{finding.rule || 'UNKNOWN'}</Tag>{finding.location && <Text code style={{ fontSize: '11px' }}>{finding.location}</Text>}</Space>
                  <Paragraph style={{ margin: '6px 0 0 0', fontSize: '13px' }}>{finding.description}</Paragraph>
                  {finding.code && (<pre style={{ background: '#f6ffed', color: '#333', padding: '8px', borderRadius: '4px', fontSize: '12px', margin: '8px 0 0 0', overflow: 'auto', maxHeight: '150px', whiteSpace: 'pre-wrap', wordBreak: 'break-word', borderLeft: '3px solid #faad14' }}>{finding.code}</pre>)}
                </Card>
              ))}
          </Card>
        </div>
      )
    } catch (e) {
      return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  const renderClawdexReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') {
      return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    }
    try {
      const report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr
      return (
        <div style={{ padding: '12px' }}>
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={8}>
                <Statistic
                  title="Status"
                  value={report.is_malicious ? 'MALICIOUS' : 'BENIGN'}
                  valueStyle={{ color: report.is_malicious ? '#ff4d4f' : '#52c41a', fontSize: '18px', fontWeight: 'bold' }}
                  prefix={report.is_malicious ? <WarningOutlined /> : <SafetyCertificateOutlined />}
                />
              </Col>
              <Col span={8}>
                <Statistic
                  title="Score"
                  value={report.score != null ? report.score : 'N/A'}
                  valueStyle={{ fontSize: '18px' }}
                />
              </Col>
              <Col span={8}>
                <Statistic
                  title="Category"
                  value={report.category || 'N/A'}
                  valueStyle={{ fontSize: '16px' }}
                />
              </Col>
            </Row>
          </Card>
          {report.reason && (
            <Alert
              message="Analysis"
              description={report.reason}
              type={report.is_malicious ? 'error' : 'success'}
              showIcon
            />
          )}
        </div>
      )
    } catch (e) {
      return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  // ==================== PyGuard Report Renderers ====================

  const renderOSSGadgetReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
  }

  const renderPyPIWarehouseReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    return <pre style={{ background: '#f5f5f5', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
  }

  // Render PyGuard report
  const renderPyGuardReport = (reportStr) => {
    try {
      const report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr

      return (
        <div style={{ padding: '12px' }}>
          {/* PyGuard v2 decision path */}
          <StaticDetectorPanel report={report} />
          {/* Package-Level Understanding */}
          {(report.package_purpose || report.package_features) && (
            <Card
              size="small"
              style={{ marginBottom: 16, background: '#f0f5ff', borderColor: '#1890ff' }}
              title={
                <Space>
                  <DatabaseOutlined style={{ color: '#1890ff' }} />
                  <Text strong style={{ color: '#1890ff' }}>Package-Level Analysis</Text>
                </Space>
              }
            >
              {report.package_purpose && (
                <div style={{ marginBottom: 12 }}>
                  <Text strong>Package Purpose:</Text>
                  <Paragraph style={{ marginTop: 4, marginBottom: 0, paddingLeft: 12 }}>
                    {report.package_purpose}
                  </Paragraph>
                </div>
              )}
              {report.package_features && (
                <div>
                  <Text strong>Key Features:</Text>
                  <Paragraph style={{ marginTop: 4, marginBottom: 0, paddingLeft: 12 }}>
                    {report.package_features}
                  </Paragraph>
                </div>
              )}
            </Card>
          )}

          {/* Summary Statistics */}
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={6}>
                <Statistic
                  title="Package Status"
                  value={report.is_package_malicious ? 'MALICIOUS' : 'BENIGN'}
                  valueStyle={{
                    color: report.is_package_malicious ? '#ff4d4f' : '#52c41a',
                    fontSize: '18px',
                    fontWeight: 'bold'
                  }}
                  prefix={report.is_package_malicious ? <WarningOutlined /> : <SafetyCertificateOutlined />}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Max Risk Level"
                  value={report.max_risk_level?.toUpperCase() || 'N/A'}
                  valueStyle={{
                    color: report.max_risk_level === 'high' ? '#ff4d4f' : report.max_risk_level === 'medium' ? '#faad14' : '#52c41a',
                    fontSize: '18px'
                  }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Files Analyzed"
                  value={report.malicious_file_count || 0}
                  suffix={`/ ${report.total_files_analyzed || 0}`}
                  valueStyle={{
                    fontSize: '18px',
                    color: report.malicious_file_count > 0 ? '#ff4d4f' : '#52c41a'
                  }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Analysis Time"
                  value={(report.total_analysis_time || 0).toFixed(2)}
                  suffix="s"
                  valueStyle={{ fontSize: '18px' }}
                />
              </Col>
            </Row>
          </Card>

          {/* File Results */}
          {report.file_results && report.file_results.length > 0 && (
            <div>
              <Title level={5} style={{ marginTop: 16, marginBottom: 12 }}>
                File Analysis Results ({report.file_results.length} files)
              </Title>

              {(() => {
                const maliciousFiles = report.file_results.filter(f => f.is_malicious)
                const benignFiles = report.file_results.filter(f => !f.is_malicious)

                return (
                  <>
                    {maliciousFiles.length > 0 && (
                      <div style={{ marginBottom: 24 }}>
                        <Alert
                          message={`Found ${maliciousFiles.length} malicious file(s)`}
                          type="error"
                          showIcon
                          style={{ marginBottom: 12 }}
                        />
                        {maliciousFiles.map((file, fileIdx) => (
                          <Card
                            key={`mal-${fileIdx}`}
                            size="small"
                            style={{ marginBottom: 12, borderColor: '#ff4d4f' }}
                            title={
                              <Space>
                                <WarningOutlined style={{ color: '#ff4d4f' }} />
                                <Text code style={{ fontSize: '12px', color: '#ff4d4f' }}>
                                  {file.file_path}
                                </Text>
                                <Tag color="red">{file.priority}</Tag>
                                <Tag color={file.max_risk_level === 'high' ? 'red' : file.max_risk_level === 'medium' ? 'orange' : 'blue'}>
                                  {file.max_risk_level?.toUpperCase()}
                                </Tag>
                              </Space>
                            }
                          >
                            <Descriptions size="small" column={2} bordered style={{ marginBottom: 12 }}>
                              <Descriptions.Item label="File Type">
                                <Tag>{file.file_type}</Tag>
                              </Descriptions.Item>
                              <Descriptions.Item label="Confidence">
                                <Progress
                                  percent={Math.round((file.max_confidence || 0) * 100)}
                                  size="small"
                                  status="exception"
                                />
                              </Descriptions.Item>
                              <Descriptions.Item label="Slices">
                                {file.malicious_slice_count} malicious / {file.slice_count} total
                              </Descriptions.Item>
                              <Descriptions.Item label="Analysis Time">
                                {file.analysis_time?.toFixed(2)}s
                              </Descriptions.Item>
                            </Descriptions>

                            {file.slice_analyses && file.slice_analyses.length > 0 && (
                              <div>
                                <Text strong style={{ fontSize: '13px' }}>
                                  Slice Analyses ({file.slice_analyses.length} slices):
                                </Text>
                                <Collapse
                                  size="small"
                                  style={{ marginTop: 8 }}
                                  items={file.slice_analyses.map((analysis, sliceIdx) => ({
                                    key: sliceIdx,
                                    label: (
                                      <Space>
                                        <Text strong>Slice #{sliceIdx + 1}</Text>
                                        <Tag color={
                                          analysis.risk_level === 'high' ? 'red' :
                                          analysis.risk_level === 'medium' ? 'orange' :
                                          analysis.risk_level === 'low' ? 'blue' : 'default'
                                        }>
                                          {analysis.risk_level?.toUpperCase() || 'BENIGN'}
                                        </Tag>
                                        {analysis.confidence !== undefined && (
                                          <Text type="secondary" style={{ fontSize: '12px' }}>
                                            Confidence: {Math.round(analysis.confidence * 100)}%
                                          </Text>
                                        )}
                                      </Space>
                                    ),
                                    children: (
                                      <div>
                                        {analysis.llm_reasoning && (
                                          <div style={{
                                            marginBottom: 16,
                                            padding: '12px',
                                            background: '#fffbe6',
                                            borderLeft: '4px solid #faad14',
                                            borderRadius: '4px'
                                          }}>
                                            <Text strong style={{ fontSize: '13px', color: '#d46b08' }}>
                                              LLM Analysis:
                                            </Text>
                                            <Paragraph style={{ marginTop: 4, marginBottom: 0, whiteSpace: 'pre-wrap' }}>
                                              {analysis.llm_reasoning}
                                            </Paragraph>
                                          </div>
                                        )}

                                        {analysis.code_snippet && (
                                          <div style={{ marginBottom: 16 }}>
                                            <Text strong style={{ fontSize: '13px' }}>
                                              Code Context:
                                            </Text>
                                            <pre style={{
                                              marginTop: 8,
                                              padding: '12px',
                                              background: '#f5f5f5',
                                              color: '#1f2937',
                                              border: '1px solid #d9d9d9',
                                              borderRadius: '4px',
                                              fontSize: '12px',
                                              lineHeight: '1.6',
                                              overflow: 'auto',
                                              maxHeight: '300px'
                                            }}>
                                              {analysis.code_snippet}
                                            </pre>
                                          </div>
                                        )}

                                        {analysis.explanation && (
                                          <div style={{ marginBottom: 12 }}>
                                            <Text strong>Explanation:</Text>
                                            <Paragraph style={{ marginTop: 4, marginBottom: 0, paddingLeft: 12 }}>
                                              {analysis.explanation}
                                            </Paragraph>
                                          </div>
                                        )}

                                        {analysis.recommendation && (
                                          <div style={{ marginBottom: 12 }}>
                                            <Text strong>Recommendation:</Text>
                                            <Paragraph style={{ marginTop: 4, marginBottom: 0, paddingLeft: 12 }}>
                                              {analysis.recommendation}
                                            </Paragraph>
                                          </div>
                                        )}
                                      </div>
                                    )
                                  }))}
                                />
                              </div>
                            )}
                          </Card>
                        ))}
                      </div>
                    )}

                    {benignFiles.length > 0 && (
                      <div>
                        <Alert
                          message={`${benignFiles.length} benign file(s) analyzed`}
                          type="success"
                          showIcon
                          style={{ marginBottom: 12 }}
                        />
                        <Collapse
                          size="small"
                          items={[{
                            key: 'benign',
                            label: <Text>Show benign files ({benignFiles.length})</Text>,
                            children: (
                              <div>
                                {benignFiles.map((file, fileIdx) => (
                                  <Card
                                    key={`ben-${fileIdx}`}
                                    size="small"
                                    style={{ marginBottom: 8, borderColor: '#52c41a' }}
                                    title={
                                      <Space>
                                        <SafetyCertificateOutlined style={{ color: '#52c41a' }} />
                                        <Text code style={{ fontSize: '11px' }}>
                                          {file.file_path}
                                        </Text>
                                        <Tag color="green">{file.priority}</Tag>
                                        <Tag>{file.file_type}</Tag>
                                      </Space>
                                    }
                                  >
                                    <Space>
                                      <Text type="secondary" style={{ fontSize: '12px' }}>
                                        Slices: {file.slice_count}
                                      </Text>
                                      <Text type="secondary" style={{ fontSize: '12px' }}>
                                        Time: {file.analysis_time?.toFixed(2)}s
                                      </Text>
                                    </Space>
                                  </Card>
                                ))}
                              </div>
                            )
                          }]}
                        />
                      </div>
                    )}
                  </>
                )
              })()}
            </div>
          )}

          {(!report.file_results || report.file_results.length === 0) && (
            <Empty
              description="No files analyzed"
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
          {typeof reportStr === 'string' ? reportStr : JSON.stringify(reportStr, null, 2)}
        </pre>
      )
    }
  }

  // Get status tag
  const getStatusTag = (status) => {
    switch (status) {
      case 'completed':
        return <Tag icon={<CheckCircleOutlined />} color="success">Completed</Tag>
      case 'detecting':
        return <Tag icon={<SyncOutlined spin />} color="processing">Detecting</Tag>
      case 'pending':
        return <Tag icon={<ClockCircleOutlined />} color="default">Pending</Tag>
      case 'failed':
        return <Tag icon={<ExclamationCircleOutlined />} color="error">Failed</Tag>
      default:
        return <Tag color="default">{status}</Tag>
    }
  }

  // Get tool result helpers
  const getToolResultColor = (result) => {
    if (result === 1) return 'red'
    if (result === 0) return 'green'
    if (result === 2) return 'orange'
    if (result === 3) return 'volcano'
    return 'default'
  }

  const getToolResultText = (result) => {
    if (result === 1) return 'Malicious'
    if (result === 0) return 'Benign'
    if (result === 2) return 'Timeout'
    if (result === 3) return 'Error'
    return 'Unknown'
  }

  const getToolResultIcon = (result) => {
    if (result === 1) return <BugOutlined style={{ color: '#ff4d4f' }} />
    if (result === 0) return <SafetyCertificateOutlined style={{ color: '#52c41a' }} />
    if (result === 2) return <ClockCircleOutlined style={{ color: '#faad14' }} />
    if (result === 3) return <ExclamationCircleOutlined style={{ color: '#ff4d4f' }} />
    return <ExclamationCircleOutlined style={{ color: '#8c8c8c' }} />
  }

  const formatToolName = (toolName) => {
    const nameMap = {
      'pyguard': 'Our Method',
      'bandit4mal': 'BANDIT4MAL',
      'pypiwarehouse': 'PyPI WAREHOUSE',
      'ossgadget': 'OSSGADGET',
      'guarddog': 'GUARDDOG'
    }
    return nameMap[toolName] || toolName.toUpperCase()
  }

  // Show loading while checking auth
  if (authLoading) {
    return (
      <div className="user-upload-detail">
        <div className="detail-hero">
          <div className="detail-hero-content">
            <div className="detail-hero-left">
              <Button
                className="detail-back-btn"
                icon={<ArrowLeftOutlined />}
                onClick={() => navigate('/userdetect')}
              >
                Back
              </Button>
              <Title level={2} className="detail-hero-title">
                <FileTextOutlined /> Detection Report
              </Title>
            </div>
          </div>
        </div>
        <div className="detail-content">
          <div className="loading-container">
            <Spin size="large" />
            <Text style={{ marginTop: 16, color: 'var(--color-primary-500)' }}>Loading...</Text>
          </div>
        </div>
      </div>
    )
  }

  // Require authentication
  if (!isAuthenticated && !token) {
    return (
      <div className="user-upload-detail">
        <div className="detail-hero">
          <div className="detail-hero-content">
            <div className="detail-hero-left">
              <Button
                className="detail-back-btn"
                icon={<ArrowLeftOutlined />}
                onClick={() => navigate('/userdetect')}
              >
                Back
              </Button>
              <Title level={2} className="detail-hero-title">
                <FileTextOutlined /> Detection Report
              </Title>
            </div>
          </div>
        </div>
        <div className="detail-content">
          <Card className="detail-auth-card">
            <Alert
              message="Authentication Required"
              description="You need to sign in to view detection results."
              type="warning"
              showIcon
              icon={<UserOutlined />}
            />
            <Button
              type="primary"
              size="large"
              onClick={() => navigate('/login', { state: { from: `/userdetect/${uploadId}` } })}
            >
              Sign In to View Results
            </Button>
          </Card>
        </div>
      </div>
    )
  }

  if (loading) {
    return (
      <div className="user-upload-detail">
        <div className="detail-hero">
          <div className="detail-hero-content">
            <div className="detail-hero-left">
              <Button
                className="detail-back-btn"
                icon={<ArrowLeftOutlined />}
                onClick={() => navigate('/userdetect')}
              >
                Back
              </Button>
              <Title level={2} className="detail-hero-title">
                <FileTextOutlined /> Detection Report
              </Title>
            </div>
          </div>
        </div>
        <div className="detail-content">
          <div className="loading-container">
            <Spin size="large" />
            <Text style={{ marginTop: 16, color: 'var(--color-primary-500)' }}>Loading detection details...</Text>
          </div>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="user-upload-detail">
        <div className="detail-hero">
          <div className="detail-hero-content">
            <div className="detail-hero-left">
              <Button
                className="detail-back-btn"
                icon={<ArrowLeftOutlined />}
                onClick={() => navigate('/userdetect')}
              >
                Back
              </Button>
              <Title level={2} className="detail-hero-title">
                <FileTextOutlined /> Detection Report
              </Title>
            </div>
          </div>
        </div>
        <div className="detail-content">
          <div className="error-container">
            <Card className="detail-auth-card">
              <Alert
                message="Error Loading Report"
                description={error}
                type="error"
                showIcon
              />
              <Button
                type="primary"
                size="large"
                onClick={() => navigate('/userdetect')}
                style={{ marginTop: 16 }}
              >
                Back to Uploads
              </Button>
            </Card>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="user-upload-detail">
      {/* Hero Header */}
      <div className="detail-hero">
        <div className="detail-hero-content">
          <div className="detail-hero-left">
            <Button
              className="detail-back-btn"
              icon={<ArrowLeftOutlined />}
              onClick={() => navigate('/userdetect')}
            >
              Back to Uploads
            </Button>
            <Title level={2} className="detail-hero-title">
              <FileTextOutlined /> Detection Report
            </Title>
          </div>
          <div className="detail-hero-right">
            {refreshing && (
              <Tag color="processing" icon={<SyncOutlined spin />}>
                Refreshing...
              </Tag>
            )}
            {uploadData?.status === 'completed' && (
              uploadData.is_malicious ? (
                <Tag color="error" style={{ fontSize: '14px', padding: '4px 12px' }}>
                  <WarningOutlined /> MALICIOUS
                </Tag>
              ) : (
                <Tag color="success" style={{ fontSize: '14px', padding: '4px 12px' }}>
                  <SafetyCertificateOutlined /> BENIGN
                </Tag>
              )
            )}
          </div>
        </div>
      </div>

      <div className="detail-content">
        <Row gutter={[24, 24]}>
          {/* Main Content */}
          <Col xs={24} lg={16}>
            {/* Upload Overview */}
            <Card
              className="overview-card"
              title={
                <Space>
                  <DatabaseOutlined />
                  Upload Overview
                </Space>
              }
              extra={
                <Button
                  icon={<ReloadOutlined />}
                  onClick={() => fetchUploadDetail(false)}
                  loading={refreshing}
                >
                  Refresh
                </Button>
              }
            >
              <div className="package-header">
                <div>
                  <Title level={3} style={{ margin: 0, color: '#1890ff' }}>
                    {uploadData.package_name}
                  </Title>
                  <Space style={{ marginTop: 8 }}>
                    <Tag style={{ fontFamily: 'Monaco, monospace', fontSize: '14px' }}>
                      {uploadData.version}
                    </Tag>
                    <Tag color="blue" style={{ fontSize: '14px' }}>
                      {uploadData.package_manager?.toUpperCase()}
                    </Tag>
                    {getStatusTag(uploadData.status)}
                    {uploadData.status === 'completed' && (
                      uploadData.is_malicious ? (
                        <Tag color="red" style={{ fontSize: '14px' }}>MALICIOUS</Tag>
                      ) : (
                        <Tag color="green" style={{ fontSize: '14px' }}>BENIGN</Tag>
                      )
                    )}
                  </Space>
                </div>
              </div>

              <Divider />

              <Descriptions column={1} bordered size="small">
                <Descriptions.Item label="Upload ID">
                  <Text code>{uploadData.id}</Text>
                </Descriptions.Item>
                <Descriptions.Item label="Original Filename">
                  {uploadData.original_filename}
                </Descriptions.Item>
                <Descriptions.Item label="File Hash (SHA256)">
                  <Text code style={{ fontSize: '11px' }}>{uploadData.file_hash}</Text>
                </Descriptions.Item>
                <Descriptions.Item label="Upload Time">
                  {new Date(uploadData.upload_time).toLocaleString()}
                </Descriptions.Item>
                {uploadData.detection_time && (
                  <Descriptions.Item label="Detection Time">
                    {new Date(uploadData.detection_time).toLocaleString()}
                  </Descriptions.Item>
                )}
                {uploadData.error_message && (
                  <Descriptions.Item label="Error">
                    <Text type="danger">{uploadData.error_message}</Text>
                  </Descriptions.Item>
                )}
              </Descriptions>
            </Card>

            {/* Detection still in progress */}
            {(uploadData.status === 'detecting' || uploadData.status === 'pending') && (
              <Card className="section-card">
                <Alert
                  message="Detection in Progress"
                  description="The file is being analyzed. This page will automatically refresh when detection is complete."
                  type="info"
                  showIcon
                  icon={<SyncOutlined spin />}
                />
              </Card>
            )}

            {/* Detection failed */}
            {uploadData.status === 'failed' && (
              <Card className="section-card">
                <Alert
                  message="Detection Failed"
                  description={uploadData.error_message || 'An error occurred during detection.'}
                  type="error"
                  showIcon
                />
              </Card>
            )}

            {/* Detection Results - PyGuard Main */}
            {uploadData.status === 'completed' && uploadData.detection_details && (
              <>
                {(() => {
                  const primaryToolName = uploadData.package_manager === 'skill' ? 'skillguard_scan' : 'pyguard'
                  const primaryTool = uploadData.detection_details.tool_details?.find(t => t.tool_name === primaryToolName)
                  if (!primaryTool) return null
                  return (
                  <Card
                    className="section-card pyguard-main-card"
                    title={
                      <Space>
                        <BugOutlined style={{ fontSize: '18px' }} />
                        <Text strong style={{ fontSize: '16px' }}>Our Tool Detection Results</Text>
                        {uploadData.detection_details.detection_results?.[primaryToolName] !== undefined && (
                          <Tag color={getToolResultColor(uploadData.detection_details.detection_results[primaryToolName])} style={{ fontSize: '14px' }}>
                            {getToolResultText(uploadData.detection_details.detection_results[primaryToolName])}
                          </Tag>
                        )}
                      </Space>
                    }
                  >
                    {(() => {
                      const pyguardTool = primaryTool
                      return (
                        <div>
                          <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
                            <Col span={8}>
                              <Statistic
                                title="Detection Result"
                                value={getToolResultText(pyguardTool.result)}
                                valueStyle={{
                                  color: pyguardTool.result === 1 ? '#ff4d4f' : pyguardTool.result === 0 ? '#52c41a' : '#8c8c8c',
                                  fontSize: '20px'
                                }}
                                prefix={getToolResultIcon(pyguardTool.result)}
                              />
                            </Col>
                            {uploadData.detection_details.execution_times?.pyguard && (
                              <Col span={8}>
                                <Statistic
                                  title="Execution Time"
                                  value={uploadData.detection_details.execution_times.pyguard.toFixed(2)}
                                  suffix="s"
                                  valueStyle={{ fontSize: '20px' }}
                                  prefix={<ClockCircleOutlined />}
                                />
                              </Col>
                            )}
                            <Col span={8}>
                              <Statistic
                                title="Detection Time"
                                value={new Date(pyguardTool.detection_time).toLocaleTimeString()}
                                valueStyle={{ fontSize: '14px' }}
                              />
                            </Col>
                          </Row>

                          {pyguardTool.report && (
                            <div className="pyguard-report">
                              {primaryToolName === 'skillguard_scan'
                                ? renderSkillGuardScanReport(pyguardTool.report)
                                : renderPyGuardReport(pyguardTool.report)
                              }
                            </div>
                          )}
                        </div>
                      )
                    })()}
                  </Card>
                  )
                })()}

                {/* Other Tools - Show ALL other tools, not just malicious ones */}
                {(() => {
                  const primaryToolName = uploadData.package_manager === 'skill' ? 'skillguard_scan' : 'pyguard'
                  const otherToolsList = uploadData.detection_details.tool_details?.filter(t => t.tool_name !== primaryToolName) || []
                  if (otherToolsList.length === 0) return null
                  return (
                  <Card
                    className="section-card"
                    title={
                      <Space>
                        <ThunderboltOutlined />
                        <Text>Other Detection Tools</Text>
                        {(() => {
                          const otherTools = otherToolsList
                          const maliciousCount = otherTools.filter(t => t.result === 1).length
                          const benignCount = otherTools.filter(t => t.result === 0).length
                          return (
                            <>
                              {maliciousCount > 0 && <Tag color="red">{maliciousCount} Malicious</Tag>}
                              {benignCount > 0 && <Tag color="green">{benignCount} Benign</Tag>}
                            </>
                          )
                        })()}
                      </Space>
                    }
                  >
                    <Collapse accordion>
                      {otherToolsList
                        .sort((a, b) => b.result - a.result) // Malicious first
                        .map((tool, index) => (
                          <Panel
                            key={index}
                            header={
                              <Space>
                                {getToolResultIcon(tool.result)}
                                <Text strong>{formatToolName(tool.tool_name)}</Text>
                                <Tag color={getToolResultColor(tool.result)}>
                                  {getToolResultText(tool.result)}
                                </Tag>
                                {uploadData.detection_details.execution_times?.[tool.tool_name] && (
                                  <Text type="secondary" style={{ fontSize: '12px' }}>
                                    ({uploadData.detection_details.execution_times[tool.tool_name].toFixed(2)}s)
                                  </Text>
                                )}
                              </Space>
                            }
                          >
                            <Descriptions column={1} size="small" bordered style={{ marginBottom: 12 }}>
                              <Descriptions.Item label="Tool Name">
                                <Text code>{tool.tool_name}</Text>
                              </Descriptions.Item>
                              <Descriptions.Item label="Result">
                                <Tag color={getToolResultColor(tool.result)}>
                                  {getToolResultText(tool.result)}
                                </Tag>
                              </Descriptions.Item>
                              {tool.execution_time && (
                                <Descriptions.Item label="Execution Time">
                                  {tool.execution_time.toFixed(2)}s
                                </Descriptions.Item>
                              )}
                            </Descriptions>

                            {tool.report && (
                              <>
                                <Divider orientation="left">Detection Report</Divider>
                                <div className="tool-report">
                                  {tool.tool_name === 'guarddog' && renderGuarddogReport(tool.report)}
                                  {tool.tool_name === 'bandit4mal' && renderBanditReport(tool.report)}
                                  {tool.tool_name === 'ossgadget' && renderOSSGadgetReport(tool.report)}
                                  {tool.tool_name === 'pypiwarehouse' && renderPyPIWarehouseReport(tool.report)}
                                  {tool.tool_name === 'skillguard_scan' && renderSkillGuardScanReport(tool.report)}
                                  {tool.tool_name === 'skill_security_scan' && renderSecurityScanReport(tool.report)}
                                  {tool.tool_name === 'llm_guard' && renderLLMGuardReport(tool.report)}
                                  {tool.tool_name === 'clawdex' && renderClawdexReport(tool.report)}
                                  {!['guarddog', 'bandit4mal', 'ossgadget', 'pypiwarehouse', 'skillguard_scan', 'skill_security_scan', 'llm_guard', 'clawdex'].includes(tool.tool_name) && (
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
                  </Card>
                  )
                })()}
              </>
            )}
          </Col>

          {/* Sidebar */}
          <Col xs={24} lg={8}>
            {/* Risk Assessment */}
            {uploadData.status === 'completed' && (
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
                    percent={uploadData.risk_score || 0}
                    strokeColor={uploadData.risk_score >= 70 ? '#ff4d4f' : uploadData.risk_score >= 40 ? '#faad14' : '#52c41a'}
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
                      title="Overall Result"
                      value={uploadData.is_malicious ? 'MALICIOUS' : 'BENIGN'}
                      valueStyle={{
                        color: uploadData.is_malicious ? '#ff4d4f' : '#52c41a',
                        fontSize: '16px'
                      }}
                      prefix={uploadData.is_malicious ? <WarningOutlined /> : <SafetyCertificateOutlined />}
                    />
                  </Col>
                  <Col span={12}>
                    <Statistic
                      title="Status"
                      value={uploadData.status?.toUpperCase()}
                      valueStyle={{ fontSize: '16px' }}
                    />
                  </Col>
                </Row>
              </Card>
            )}

            {/* Detection Summary */}
            {uploadData.status === 'completed' && uploadData.detection_details?.detection_results && (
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
                  {Object.entries(uploadData.detection_details.detection_results)
                    .sort(([toolA], [toolB]) => {
                      if (toolA.toUpperCase() === 'PYGUARD') return -1
                      if (toolB.toUpperCase() === 'PYGUARD') return 1
                      return toolA.localeCompare(toolB)
                    })
                    .map(([tool, result]) => (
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
                          {uploadData.detection_details.execution_times?.[tool] && (
                            <Text type="secondary" style={{ fontSize: '12px' }}>
                              Execution time: {uploadData.detection_details.execution_times[tool].toFixed(2)}s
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

export default UserUploadDetail
