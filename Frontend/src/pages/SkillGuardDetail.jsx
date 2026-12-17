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
  CloudDownloadOutlined,
  CloudOutlined
} from '@ant-design/icons'
import { getSkillGuardSkillDetail } from '../services/skillguardApi'
import './SkillGuardDetail.css'

const PLATFORM_COLOR = { SkillsMP: 'cyan', ClawHub: 'purple', SkillHub: 'geekblue', 'skills.sh': 'gold' }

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

  // Render skillguard_scan report
  // Supports both legacy format (prompt_injection + malicious_code)
  // and new Agent SDK format (verdict + findings + reasoning)
  const renderSkillGuardScanReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') {
      return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    }

    try {
      const report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr

      const riskColors = {
        CRITICAL: '#ff4d4f', HIGH: '#ff4d4f', MEDIUM: '#faad14', LOW: '#1890ff', SAFE: '#52c41a'
      }
      const severityTagColor = (sev) => {
        const s = (sev || '').toUpperCase()
        if (s === 'CRITICAL') return 'red'
        if (s === 'HIGH') return 'volcano'
        if (s === 'MEDIUM') return 'orange'
        if (s === 'LOW') return 'blue'
        return 'default'
      }

      // Detect format: new Agent SDK has 'verdict' field
      const isAgentFormat = report.verdict !== undefined

      if (isAgentFormat) {
        // ── New Agent SDK format ──
        const riskLevel = (report.risk_level || 'SAFE').toUpperCase()
        const verdict = report.verdict || 'unknown'
        const findings = report.findings || []
        const reasoning = report.reasoning || ''
        const attackPatterns = report.attack_patterns || []

        const verdictColor = verdict === 'malicious' ? 'red' : verdict === 'suspicious' ? 'orange' : 'green'

        return (
          <div style={{ padding: '12px' }}>
            {/* Summary Stats */}
            <Card size="small" style={{ marginBottom: 16 }}>
              <Row gutter={[16, 16]}>
                <Col span={6}>
                  <Statistic
                    title="Risk Level"
                    value={riskLevel}
                    valueStyle={{ color: riskColors[riskLevel] || '#52c41a', fontSize: '18px', fontWeight: 'bold' }}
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
                    title="Verdict"
                    value={verdict.toUpperCase()}
                    valueStyle={{ fontSize: '18px', color: verdictColor === 'red' ? '#ff4d4f' : verdictColor === 'orange' ? '#faad14' : '#52c41a' }}
                  />
                </Col>
                <Col span={6}>
                  <Statistic
                    title="Findings"
                    value={findings.length}
                    valueStyle={{ fontSize: '18px', color: findings.length > 0 ? '#ff4d4f' : '#52c41a' }}
                  />
                </Col>
              </Row>
            </Card>

            {/* Overall Status */}
            {report.is_safe === true && (
              <Alert message="No security issues detected" type="success" showIcon style={{ marginBottom: 16 }} />
            )}
            {report.is_safe === false && (
              <Alert
                message="Security threats detected"
                description={report.summary || `Found ${findings.length} issue(s)`}
                type="error"
                showIcon
                style={{ marginBottom: 16 }}
              />
            )}

            {/* Findings */}
            {findings.length > 0 && (
              <Card
                size="small"
                style={{ marginBottom: 16, borderColor: '#ff4d4f' }}
                title={<Space><Tag color="red">FINDINGS</Tag><Text strong>{findings.length} issue(s) detected</Text></Space>}
              >
                {findings.map((finding, idx) => (
                  <Card
                    key={idx}
                    size="small"
                    style={{
                      marginBottom: idx < findings.length - 1 ? 10 : 0,
                      borderLeft: `3px solid ${riskColors[(finding.severity || '').toUpperCase()] || '#d9d9d9'}`
                    }}
                  >
                    <Space style={{ marginBottom: 6 }} wrap>
                      <Tag color={severityTagColor(finding.severity)}>{(finding.severity || 'INFO').toUpperCase()}</Tag>
                      {finding.category && <Tag color="purple">{finding.category}</Tag>}
                      {finding.type && <Tag>{finding.type}</Tag>}
                      {finding.source && <Text code style={{ fontSize: '11px' }}>{finding.source}</Text>}
                    </Space>
                    <Paragraph style={{ margin: '6px 0 0 0', fontSize: '13px' }}>{finding.description}</Paragraph>
                    {finding.evidence && (
                      <pre style={{
                        background: '#fff2f0', color: '#333', padding: '8px', borderRadius: '4px',
                        fontSize: '12px', margin: '8px 0 0 0', overflow: 'auto', maxHeight: '150px',
                        whiteSpace: 'pre-wrap', wordBreak: 'break-word', borderLeft: '3px solid #ff4d4f'
                      }}>
                        {finding.evidence}
                      </pre>
                    )}
                  </Card>
                ))}
              </Card>
            )}

            {/* Attack Patterns */}
            {attackPatterns.length > 0 && (
              <Card
                size="small"
                style={{ marginBottom: 16 }}
                title={<Space><Tag color="volcano">ATTACK PATTERNS</Tag><Text strong>{attackPatterns.length} pattern(s) matched</Text></Space>}
              >
                {attackPatterns.map((pattern, idx) => (
                  <div key={idx} style={{ marginBottom: idx < attackPatterns.length - 1 ? 12 : 0 }}>
                    <Space>
                      <Text strong>{pattern.pattern_name}</Text>
                      {pattern.cross_layer && <Tag color="magenta">CROSS-LAYER</Tag>}
                    </Space>
                    <Paragraph type="secondary" style={{ margin: '4px 0 0 0', fontSize: '13px' }}>{pattern.description}</Paragraph>
                  </div>
                ))}
              </Card>
            )}

            {/* Reasoning */}
            {reasoning && (
              <Card size="small" title={<Text strong>Analysis Reasoning</Text>}>
                <Paragraph style={{ fontSize: '13px', whiteSpace: 'pre-wrap' }}>{reasoning}</Paragraph>
              </Card>
            )}
          </div>
        )
      }

      // ── Legacy format (prompt_injection + malicious_code) ──
      const riskLevel = report.risk_level || 'SAFE'
      const lineA = report.prompt_injection || {}
      const lineB = report.malicious_code || {}
      const lineAFindings = lineA.findings || []
      const lineBFindings = lineB.findings || []

      return (
        <div style={{ padding: '12px' }}>
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={6}>
                <Statistic title="Risk Level" value={riskLevel}
                  valueStyle={{ color: riskColors[riskLevel] || '#52c41a', fontSize: '18px', fontWeight: 'bold' }} />
              </Col>
              <Col span={6}>
                <Statistic title="Risk Score" value={report.risk_score || 0} suffix="/ 100"
                  valueStyle={{ fontSize: '18px', color: getRiskColor(report.risk_score || 0) }} />
              </Col>
              <Col span={6}>
                <Statistic title="Findings" value={report.findings_count || 0}
                  valueStyle={{ fontSize: '18px', color: (report.findings_count || 0) > 0 ? '#ff4d4f' : '#52c41a' }} />
              </Col>
              <Col span={6}>
                <Statistic title="Files Scanned"
                  value={(lineA.files_scanned?.length || 0) + (lineB.files_scanned?.length || 0)}
                  valueStyle={{ fontSize: '18px' }} />
              </Col>
            </Row>
          </Card>

          {report.is_safe === true && (
            <Alert message="No security issues detected" type="success" showIcon style={{ marginBottom: 16 }} />
          )}
          {report.is_safe === false && (
            <Alert message="Security threats detected"
              description={report.summary || `Found ${report.findings_count || 0} issue(s)`}
              type="error" showIcon style={{ marginBottom: 16 }} />
          )}

          <Card size="small" style={{ marginBottom: 16, borderColor: lineAFindings.length > 0 ? '#ff4d4f' : '#d9d9d9' }}
            title={<Space><Tag color={lineAFindings.length > 0 ? 'red' : 'green'}>{lineAFindings.length > 0 ? 'THREATS FOUND' : 'CLEAN'}</Tag>
              <Text strong>Line A: Prompt Injection Scan</Text>
              <Text type="secondary" style={{ fontSize: '12px' }}>({lineA.files_scanned?.length || 0} files)</Text></Space>}>
            {lineAFindings.length === 0 ? <Text type="secondary">No prompt injection threats detected.</Text> :
              lineAFindings.map((finding, idx) => (
                <Card key={idx} size="small" style={{ marginBottom: idx < lineAFindings.length - 1 ? 10 : 0,
                  borderLeft: `3px solid ${riskColors[(finding.severity || '').toUpperCase()] || '#d9d9d9'}` }}>
                  <Space style={{ marginBottom: 6 }}>
                    <Tag color={severityTagColor(finding.severity)}>{(finding.severity || 'INFO').toUpperCase()}</Tag>
                    <Tag>{finding.category || 'UNKNOWN'}</Tag>
                    {finding.file && <Text code style={{ fontSize: '11px' }}>{finding.file}</Text>}
                  </Space>
                  <Paragraph style={{ margin: '6px 0 0 0', fontSize: '13px' }}>{finding.description}</Paragraph>
                  {finding.evidence && (<pre style={{ background: '#fff2f0', color: '#333', padding: '8px', borderRadius: '4px',
                    fontSize: '12px', margin: '8px 0 0 0', overflow: 'auto', maxHeight: '150px',
                    whiteSpace: 'pre-wrap', wordBreak: 'break-word', borderLeft: '3px solid #ff4d4f' }}>{finding.evidence}</pre>)}
                </Card>
              ))}
          </Card>

          <Card size="small" style={{ marginBottom: 0, borderColor: lineBFindings.length > 0 ? '#ff4d4f' : '#d9d9d9' }}
            title={<Space><Tag color={lineBFindings.length > 0 ? 'red' : 'green'}>{lineBFindings.length > 0 ? 'THREATS FOUND' : 'CLEAN'}</Tag>
              <Text strong>Line B: Malicious Code Scan</Text>
              <Text type="secondary" style={{ fontSize: '12px' }}>({lineB.files_scanned?.length || 0} files)</Text></Space>}>
            {lineBFindings.length === 0 ? <Text type="secondary">No malicious code patterns detected.</Text> :
              lineBFindings.map((finding, idx) => (
                <Card key={idx} size="small" style={{ marginBottom: idx < lineBFindings.length - 1 ? 10 : 0,
                  borderLeft: `3px solid ${riskColors[(finding.severity || '').toUpperCase()] || '#d9d9d9'}` }}>
                  <Space style={{ marginBottom: 6 }}>
                    <Tag color={severityTagColor(finding.severity)}>{(finding.severity || 'INFO').toUpperCase()}</Tag>
                    <Tag color="purple">{finding.rule || 'UNKNOWN'}</Tag>
                    {finding.location && <Text code style={{ fontSize: '11px' }}>{finding.location}</Text>}
                  </Space>
                  <Paragraph style={{ margin: '6px 0 0 0', fontSize: '13px' }}>{finding.description}</Paragraph>
                  {finding.code && (<pre style={{ background: '#f6ffed', color: '#333', padding: '8px', borderRadius: '4px',
                    fontSize: '12px', margin: '8px 0 0 0', overflow: 'auto', maxHeight: '150px',
                    whiteSpace: 'pre-wrap', wordBreak: 'break-word', borderLeft: '3px solid #faad14' }}>{finding.code}</pre>)}
                </Card>
              ))}
          </Card>
        </div>
      )
    } catch (e) {
      console.error('Failed to parse SkillGuard scan report:', e)
      return (
        <pre style={{
          background: '#f5f5f5', color: '#333', padding: '12px', borderRadius: '4px',
          overflow: 'auto', maxHeight: '400px', fontSize: '12px',
          lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word'
        }}>
          {reportStr}
        </pre>
      )
    }
  }

  // Render cisco_skill_scanner report (Cisco AI Defense skill-scanner, static mode)
  const renderCiscoScanReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') {
      return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    }
    let report
    try {
      report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr
    } catch (e) {
      return <pre style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
    const sevColor = { CRITICAL: 'red', HIGH: 'volcano', MEDIUM: 'orange', LOW: 'blue', INFO: 'default' }
    const findings = report.findings || []
    return (
      <div style={{ padding: '12px' }}>
        <Card size="small" style={{ marginBottom: 16 }}>
          <Row gutter={[16, 16]}>
            <Col span={8}>
              <Statistic title="Max Severity" value={report.max_severity || 'N/A'}
                valueStyle={{ fontSize: '18px', fontWeight: 'bold',
                  color: report.is_safe === false ? '#ff4d4f' : '#52c41a' }} />
            </Col>
            <Col span={8}>
              <Statistic title="Findings" value={report.findings_count ?? findings.length}
                valueStyle={{ fontSize: '18px' }} />
            </Col>
            <Col span={8}>
              <Statistic title="Scan Time"
                value={report.scan_duration_seconds != null ? `${report.scan_duration_seconds.toFixed(2)}s` : 'N/A'}
                valueStyle={{ fontSize: '18px' }} />
            </Col>
          </Row>
        </Card>
        {report.is_safe === true && (
          <Alert message="No HIGH or CRITICAL findings" type="success" showIcon style={{ marginBottom: 16 }} />
        )}
        {report.is_safe === false && (
          <Alert message="HIGH or CRITICAL findings detected" type="error" showIcon style={{ marginBottom: 16 }} />
        )}
        {findings.map((f, idx) => (
          <Card key={f.id || idx} size="small" style={{ marginBottom: 12 }}
            title={
              <Space wrap>
                <Tag color={sevColor[f.severity] || 'default'}>{f.severity}</Tag>
                <Text strong>{f.title || f.rule_id}</Text>
                <Text type="secondary" style={{ fontSize: '12px' }}>{f.rule_id}</Text>
              </Space>
            }>
            {f.description && <Paragraph style={{ marginBottom: 8 }}>{f.description}</Paragraph>}
            {f.file_path && (
              <div style={{ marginBottom: 8 }}>
                <Text type="secondary" style={{ fontSize: '12px' }}>
                  File: <Text code style={{ fontSize: '11px' }}>
                    {f.file_path}{f.line_number ? `:${f.line_number}` : ''}
                  </Text>
                  {f.category && <> &nbsp; Category: <Text code style={{ fontSize: '11px' }}>{f.category}</Text></>}
                  {f.analyzer && <> &nbsp; Analyzer: <Text code style={{ fontSize: '11px' }}>{f.analyzer}</Text></>}
                </Text>
              </div>
            )}
            {f.snippet && (
              <pre style={{ background: '#f5f5f5', color: '#333', padding: '8px', borderRadius: '4px',
                fontSize: '12px', overflow: 'auto', maxHeight: '200px', whiteSpace: 'pre-wrap',
                wordBreak: 'break-word' }}>{f.snippet}</pre>
            )}
            {f.remediation && <Text type="secondary" style={{ fontSize: '12px' }}>Remediation: {f.remediation}</Text>}
          </Card>
        ))}
        {report.findings_truncated > 0 && (
          <Text type="secondary">{report.findings_truncated} more lower-severity findings not stored.</Text>
        )}
      </div>
    )
  }

  // Render llm_guard report (historical rows only — the tool was removed)
  const renderLLMGuardReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') {
      return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    }

    try {
      const report = typeof reportStr === 'string' ? JSON.parse(reportStr) : reportStr

      const riskLevelColor = {
        critical: '#ff4d4f', high: '#ff4d4f', medium: '#faad14', low: '#1890ff', safe: '#52c41a'
      }

      return (
        <div style={{ padding: '12px' }}>
          <Card size="small" style={{ marginBottom: 16 }}>
            <Row gutter={[16, 16]}>
              <Col span={6}>
                <Statistic
                  title="Risk Level"
                  value={report.risk_level?.toUpperCase() || 'N/A'}
                  valueStyle={{
                    color: riskLevelColor[report.risk_level] || '#52c41a',
                    fontSize: '18px',
                    fontWeight: 'bold'
                  }}
                />
              </Col>
              <Col span={6}>
                <Statistic
                  title="Risk Score"
                  value={report.risk_score != null ? (report.risk_score * 100).toFixed(0) : 0}
                  suffix="/ 100"
                  valueStyle={{
                    fontSize: '18px',
                    color: getRiskColor((report.risk_score || 0) * 100)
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
              type="error"
              showIcon
              style={{ marginBottom: 16 }}
            />
          )}

          {report.issues && report.issues.length > 0 && (
            <div>
              <Title level={5} style={{ marginBottom: 12 }}>
                Security Issues ({report.issues.length})
              </Title>
              {report.issues.map((issue, idx) => (
                <Card
                  key={idx}
                  size="small"
                  style={{ marginBottom: 12, borderColor: issue.risk_score >= 0.7 ? '#ff4d4f' : '#faad14' }}
                  title={
                    <Space>
                      <WarningOutlined style={{ color: issue.risk_score >= 0.7 ? '#ff4d4f' : '#faad14' }} />
                      <Text strong>{issue.scanner?.replace(/_/g, ' ').toUpperCase() || `Issue #${idx + 1}`}</Text>
                      <Tag color={issue.risk_score >= 0.7 ? 'red' : 'orange'}>
                        Score: {(issue.risk_score * 100).toFixed(0)}
                      </Tag>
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
                    <pre style={{
                      background: '#f5f5f5',
                      color: '#333',
                      padding: '8px',
                      borderRadius: '4px',
                      fontSize: '12px',
                      margin: 0,
                      overflow: 'auto',
                      maxHeight: '200px',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word'
                    }}>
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
      console.error('Failed to parse LLM Guard report:', e)
      return (
        <pre style={{
          background: '#f5f5f5', padding: '12px', borderRadius: '4px',
          overflow: 'auto', maxHeight: '400px', fontSize: '12px',
          lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word'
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

  // Determine effective detection flag: skillguard_scan result takes priority
  const sgScanResult = skillData?.detection_results?.skillguard_scan
  const effectiveFlag = sgScanResult !== undefined
    ? (sgScanResult === 1 ? 'malicious' : sgScanResult === 0 ? 'benign' : sgScanResult === 2 ? 'timeout' : 'error')
    : skillData?.detection_flag

  // Split tool_details: Our Tool vs Baseline Tools
  const ourTool = skillData?.tool_details?.filter(t => t.tool_name === 'skillguard_scan') || []
  const baselineTools = skillData?.tool_details?.filter(t => t.tool_name !== 'skillguard_scan') || []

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
                    <Tag color={getFlagColor(effectiveFlag)} style={{ fontSize: '14px' }}>
                      {effectiveFlag?.toUpperCase() || 'UNKNOWN'}
                    </Tag>
                    {skillData.platform && (
                      <Tag color={PLATFORM_COLOR[skillData.platform] || 'cyan'} icon={<CloudOutlined />} style={{ fontSize: '14px' }}>
                        {skillData.platform}
                      </Tag>
                    )}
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
                <Descriptions.Item label="Platform">
                  <Tag color={PLATFORM_COLOR[skillData.platform] || 'cyan'} icon={<CloudOutlined />}>
                    {skillData.platform || 'Unknown'}
                  </Tag>
                </Descriptions.Item>
                {skillData.description && (
                  <Descriptions.Item label="Description">
                    {skillData.description}
                  </Descriptions.Item>
                )}
                {skillData.github_url && (
                  <Descriptions.Item label={skillData.github_url.includes('github.com') ? 'GitHub' : 'Source'}>
                    <a href={skillData.github_url} target="_blank" rel="noopener noreferrer">
                      {skillData.github_url.includes('github.com') ? <GithubOutlined /> : <LinkOutlined />} {skillData.github_url}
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

            {/* Our Tool - SkillGuard Scan */}
            {ourTool.length > 0 && (
              <Card
                className="section-card"
                title={
                  <Space>
                    <SafetyCertificateOutlined style={{ fontSize: '18px', color: '#1890ff' }} />
                    <Text strong style={{ fontSize: '16px' }}>Our Tool</Text>
                    <Tag color={getFlagColor(effectiveFlag)}>
                      {effectiveFlag?.toUpperCase()}
                    </Tag>
                  </Space>
                }
              >
                <Collapse defaultActiveKey={['0']}>
                  {ourTool.map((tool, index) => (
                    <Panel
                      key={String(index)}
                      header={
                        <Space>
                          {getResultIcon(tool.result)}
                          <Text strong>SKILLGUARD SCAN</Text>
                          <Tag color={getResultColor(tool.result)}>
                            {getResultText(tool.result)}
                          </Tag>
                          <Text type="secondary" style={{ fontSize: '12px' }}>
                            {tool.execution_time ? `${tool.execution_time.toFixed(2)}s` : ''}
                          </Text>
                        </Space>
                      }
                    >
                      {tool.report && (
                        <div className="tool-report">
                          {renderSkillGuardScanReport(tool.report)}
                        </div>
                      )}
                    </Panel>
                  ))}
                </Collapse>
              </Card>
            )}

            {/* Baseline Tools */}
            {baselineTools.length > 0 && (
              <Card
                className="section-card"
                title={
                  <Space>
                    <ThunderboltOutlined style={{ fontSize: '18px' }} />
                    <Text strong style={{ fontSize: '16px' }}>Baseline Tools</Text>
                  </Space>
                }
              >
                <Collapse
                  defaultActiveKey={
                    baselineTools.some(t => t.result === 1)
                      ? baselineTools.map((t, i) => t.result === 1 ? String(i) : null).filter(Boolean)
                      : ['0']
                  }
                >
                  {baselineTools.map((tool, index) => (
                    <Panel
                      key={String(index)}
                      header={
                        <Space>
                          {getResultIcon(tool.result)}
                          <Text strong>{tool.tool_name?.toUpperCase()}</Text>
                          <Tag color={getResultColor(tool.result)}>
                            {getResultText(tool.result)}
                          </Tag>
                          <Text type="secondary" style={{ fontSize: '12px' }}>
                            {tool.execution_time ? `${tool.execution_time.toFixed(2)}s` : ''}
                          </Text>
                        </Space>
                      }
                    >
                      {tool.report && (
                        <div className="tool-report">
                          {tool.tool_name === 'skill_security_scan'
                            ? renderSecurityScanReport(tool.report)
                            : tool.tool_name === 'llm_guard'
                              ? renderLLMGuardReport(tool.report)
                            : tool.tool_name === 'cisco_skill_scanner'
                              ? renderCiscoScanReport(tool.report)
                              : (
                                <pre style={{
                                  background: '#f5f5f5',
                                  color: '#333',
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
                      )}
                    </Panel>
                  ))}
                </Collapse>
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
                {skillData.detection_results.skillguard_scan !== undefined && (
                  <>
                    <Text type="secondary" style={{ fontSize: '12px', fontWeight: 'bold' }}>OUR TOOL</Text>
                    <div style={{ marginTop: 6, marginBottom: 12, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <Space>
                        {getResultIcon(skillData.detection_results.skillguard_scan)}
                        <Text strong>SKILLGUARD SCAN</Text>
                      </Space>
                      <Tag color={getResultColor(skillData.detection_results.skillguard_scan)}>
                        {getResultText(skillData.detection_results.skillguard_scan)}
                      </Tag>
                    </div>
                    <Divider style={{ margin: '8px 0' }} />
                  </>
                )}
                <Text type="secondary" style={{ fontSize: '12px', fontWeight: 'bold' }}>BASELINE TOOLS</Text>
                {Object.entries(skillData.detection_results)
                  .filter(([tool]) => tool !== 'skillguard_scan')
                  .map(([tool, result]) => (
                    <div key={tool} style={{ marginTop: 6, marginBottom: 6, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <Space>
                        {getResultIcon(result)}
                        <Text strong>{tool.toUpperCase()}</Text>
                      </Space>
                      <Tag color={getResultColor(result)}>
                        {getResultText(result)}
                      </Tag>
                    </div>
                  ))
                }
              </Card>
            )}
          </Col>
        </Row>
      </div>
    </div>
  )
}

export default SkillGuardDetail
