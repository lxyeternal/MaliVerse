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
  ThunderboltOutlined,
  FileTextOutlined
} from '@ant-design/icons'
import { getPkgGuardPackageDetail } from '../services/pkgguardApi'
import StaticDetectorPanel from '../components/StaticDetectorPanel'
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

  // Render Guarddog report in formatted way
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
                          <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '8px', borderRadius: '4px', overflow: 'auto', maxHeight: '120px', fontSize: '11px', whiteSpace: 'pre-wrap', wordBreak: 'break-word', marginTop: 4 }}>{String(m.code).substring(0, 400)}</pre>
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

      // Parse guarddog output
      const lines = reportStr.trim().split('\n')
      const indicators = []
      let currentIndicator = null
      
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]
        
        // Match lines like "exfiltrate-sensitive-data: found 1 source code matches"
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
          // Detail line starts with *
          currentIndicator.details.push(line.trim().substring(1).trim())
        }
      }
      
      if (currentIndicator) {
        indicators.push(currentIndicator)
      }
      
      if (indicators.length === 0) {
        // Fallback to showing first line if it contains summary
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
        return <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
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
      console.error('Failed to parse Guarddog report:', e)
      return <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  // Render Bandit4mal report in formatted way
  const renderBanditReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    
    try {
      const lines = reportStr.trim().split('\n')
      const issues = []
      let currentIssue = null
      
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]
        
        // Match lines like ">> Issue: [B824:url_found] url_found"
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
        return <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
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
                {issue.moreInfo && <Descriptions.Item label="More Info"><a href={issue.moreInfo} target="_blank" rel="noopener noreferrer">{issue.moreInfo}</a></Descriptions.Item>}
              </Descriptions>
              {issue.code.length > 0 && (
                <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '8px', borderRadius: '4px', fontSize: '11px', margin: 0, overflow: 'auto' }}>
                  {issue.code.join('\n')}
                </pre>
              )}
            </Card>
          ))}
        </div>
      )
    } catch (e) {
      console.error('Failed to parse Bandit report:', e)
      return <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  // Render OSSGadget report in formatted way
  const renderOSSGadgetReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    
    try {
      const lines = reportStr.trim().split('\n')
      const matches = []
      let currentMatch = null
      
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]
        
        // Match lines like "[31m--[ [0m[34mMatch #[0m[33m1[0m"
        if (line.includes('Match #')) {
          if (currentMatch) {
            matches.push(currentMatch)
          }
          currentMatch = {
            ruleId: '',
            tag: '',
            severity: '',
            confidence: '',
            filename: '',
            pattern: '',
            code: []
          }
        } else if (currentMatch) {
          if (line.includes('Rule Id:')) {
            currentMatch.ruleId = line.split('Rule Id:')[1]?.replace(/\x1B\[\d+m/g, '').trim() || ''
          } else if (line.includes('Tag:')) {
            currentMatch.tag = line.split('Tag:')[1]?.replace(/\x1B\[\d+m/g, '').trim() || ''
          } else if (line.includes('Severity:')) {
            const match = line.match(/Severity:\s+([^,]+),\s+Confidence:\s+(.+)/)
            if (match) {
              currentMatch.severity = match[1].replace(/\x1B\[\d+m/g, '').trim()
              currentMatch.confidence = match[2].replace(/\x1B\[\d+m/g, '').trim()
            }
          } else if (line.includes('Filename:')) {
            currentMatch.filename = line.split('Filename:')[1]?.replace(/\x1B\[\d+m/g, '').trim() || ''
          } else if (line.includes('Pattern:')) {
            currentMatch.pattern = line.split('Pattern:')[1]?.replace(/\x1B\[\d+m/g, '').trim() || ''
          } else if (line.match(/^\x1B\[\d+;\d+m\d+\s+\|/) || line.match(/^\d+\s+\|/)) {
            currentMatch.code.push(line.replace(/\x1B\[\d+;\d+m/g, '').replace(/\x1B\[\d+m/g, ''))
          }
        }
      }
      
      if (currentMatch) {
        matches.push(currentMatch)
      }
      
      if (matches.length === 0) {
        return <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
      }
      
      return (
        <div style={{ padding: '12px' }}>
          <Alert
            message={`${matches.length} match(es) found`}
            type="error"
            showIcon
            style={{ marginBottom: 16 }}
          />
          {matches.map((match, idx) => (
            <Card key={idx} size="small" style={{ marginBottom: 12 }} title={
              <Space>
                <WarningOutlined style={{ color: '#ff4d4f' }} />
                <Text code>{match.ruleId}</Text>
                <Tag color="red">{match.severity}</Tag>
              </Space>
            }>
              <Descriptions size="small" column={1} bordered style={{ marginBottom: 8 }}>
                <Descriptions.Item label="Tag"><Text code style={{ fontSize: '11px' }}>{match.tag}</Text></Descriptions.Item>
                <Descriptions.Item label="Severity">
                  <Space>
                    <Tag color="red">{match.severity}</Tag>
                    <Tag color="blue">{match.confidence} Confidence</Tag>
                  </Space>
                </Descriptions.Item>
                {match.filename && <Descriptions.Item label="Filename"><Text code style={{ fontSize: '11px' }}>{match.filename}</Text></Descriptions.Item>}
                {match.pattern && <Descriptions.Item label="Pattern"><Text code style={{ fontSize: '11px' }}>{match.pattern}</Text></Descriptions.Item>}
              </Descriptions>
              {match.code.length > 0 && (
                <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '8px', borderRadius: '4px', fontSize: '11px', margin: 0, overflow: 'auto' }}>
                  {match.code.join('\n')}
                </pre>
              )}
            </Card>
          ))}
        </div>
      )
    } catch (e) {
      console.error('Failed to parse OSSGadget report:', e)
      return <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  // Render PyPIWarehouse report in formatted way
  const renderPyPIWarehouseReport = (reportStr) => {
    if (!reportStr || reportStr.trim() === '') return <Empty description="No report data" image={Empty.PRESENTED_IMAGE_SIMPLE} />
    
    try {
      const lines = reportStr.trim().split('\n')
      const detections = {}
      
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]
        
        // Parse lines like "networking_in_setup /path/to/file.py"
        const parts = line.split(' ')
        if (parts.length >= 2) {
          const detectionType = parts[0]
          const filePath = parts[1]
          const detail = parts.slice(2).join(' ')
          
          if (!detections[detectionType]) {
            detections[detectionType] = []
          }
          
          detections[detectionType].push({
            file: filePath,
            detail: detail
          })
        }
      }
      
      const detectionKeys = Object.keys(detections)
      if (detectionKeys.length === 0) {
        return <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
      }
      
      return (
        <div style={{ padding: '12px' }}>
          <Alert
            message={`Found ${detectionKeys.length} detection type(s)`}
            type="warning"
            showIcon
            style={{ marginBottom: 16 }}
          />
          {detectionKeys.map((detectionType, idx) => (
            <Card key={idx} size="small" style={{ marginBottom: 12 }} title={
              <Space>
                <BugOutlined style={{ color: '#faad14' }} />
                <Text strong>{detectionType.replace(/_/g, ' ')}</Text>
                <Tag color="orange">{detections[detectionType].length} match{detections[detectionType].length > 1 ? 'es' : ''}</Tag>
              </Space>
            }>
              <Collapse 
                size="small"
                items={detections[detectionType].map((item, itemIdx) => ({
                  key: itemIdx,
                  label: <Text code style={{ fontSize: '11px' }}>{item.file}</Text>,
                  children: item.detail ? <Text style={{ fontSize: '12px' }}>{item.detail}</Text> : <Text type="secondary" style={{ fontSize: '12px' }}>No additional details</Text>
                }))}
              />
            </Card>
          ))}
        </div>
      )
    } catch (e) {
      console.error('Failed to parse PyPIWarehouse report:', e)
      return <pre style={{ background: '#1e1e1e', color: '#d4d4d4', padding: '12px', borderRadius: '4px', overflow: 'auto', maxHeight: '400px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{reportStr}</pre>
    }
  }

  // Render PyGuard report in formatted way (NEW: Complete data structure with package purpose, all files, code snippets, LLM reasoning)
  const renderPyGuardReport = (reportStr) => {
    try {
      const report = JSON.parse(reportStr)
      
      return (
        <div style={{ padding: '12px' }}>
          {/* PyGuard v2 decision path: static tiers, rules, ML score, evidence, analyst outcome */}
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
                  <Text strong>📦 Package Purpose:</Text>
                  <Paragraph style={{ marginTop: 4, marginBottom: 0, paddingLeft: 12 }}>
                    {report.package_purpose}
                  </Paragraph>
                </div>
              )}
              {report.package_features && (
                <div>
                  <Text strong>✨ Key Features:</Text>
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

          {/* All Files (Including Benign) */}
          {report.file_results && report.file_results.length > 0 && (
            <div>
              <Title level={5} style={{ marginTop: 16, marginBottom: 12 }}>
                📁 File Analysis Results ({report.file_results.length} files)
              </Title>
              
              {/* Group files: malicious first, then benign */}
              {(() => {
                const maliciousFiles = report.file_results.filter(f => f.is_malicious)
                const benignFiles = report.file_results.filter(f => !f.is_malicious)
                
                return (
                  <>
                    {/* Malicious Files Section */}
                    {maliciousFiles.length > 0 && (
                      <div style={{ marginBottom: 24 }}>
                        <Alert
                          message={`⚠️ Found ${maliciousFiles.length} malicious file(s)`}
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

                            {/* All Slice Analyses (with LLM reasoning and code) */}
                            {file.slice_analyses && file.slice_analyses.length > 0 && (
                              <div>
                                <Text strong style={{ fontSize: '13px' }}>
                                  🔬 Slice Analyses ({file.slice_analyses.length} slices):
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
                                        {/* LLM Reasoning - Most Important! */}
                                        {analysis.llm_reasoning && (
                                          <div style={{ 
                                            marginBottom: 16, 
                                            padding: '12px', 
                                            background: '#fffbe6', 
                                            borderLeft: '4px solid #faad14',
                                            borderRadius: '4px'
                                          }}>
                                            <Space direction="vertical" size={4} style={{ width: '100%' }}>
                                              <Text strong style={{ fontSize: '13px', color: '#d46b08' }}>
                                                🤖 LLM Analysis:
                                              </Text>
                                              <Paragraph style={{ marginBottom: 0, whiteSpace: 'pre-wrap' }}>
                                                {analysis.llm_reasoning}
                            </Paragraph>
                                            </Space>
                                          </div>
                                        )}

                                        {/* Code Snippet - Show actual code */}
                                        {analysis.code_snippet && (
                                          <div style={{ marginBottom: 16 }}>
                                            <Text strong style={{ fontSize: '13px' }}>
                                              📝 Code Context:
                                            </Text>
                                            <pre style={{
                                              marginTop: 8,
                                              padding: '12px',
                                              background: '#1e1e1e',
                                              color: '#d4d4d4',
                                              border: '1px solid #3c3c3c',
                                              borderRadius: '4px',
                                              fontSize: '12px',
                                              lineHeight: '1.6',
                                              overflow: 'auto',
                                              overflowY: 'scroll',
                                              maxHeight: '600px'
                                            }}>
                                              {analysis.code_snippet}
                                            </pre>
                                          </div>
                                        )}

                                        {/* Explanation */}
                                        {analysis.explanation && (
                              <div style={{ marginBottom: 12 }}>
                                            <Text strong>💡 Explanation:</Text>
                                            <Paragraph style={{ marginTop: 4, marginBottom: 0, paddingLeft: 12 }}>
                                              {analysis.explanation}
                                            </Paragraph>
                                          </div>
                                        )}

                                        {/* Recommendation */}
                                        {analysis.recommendation && (
                                          <div style={{ marginBottom: 12 }}>
                                            <Text strong>🛡️ Recommendation:</Text>
                                            <Paragraph style={{ marginTop: 4, marginBottom: 0, paddingLeft: 12 }}>
                                              {analysis.recommendation}
                                            </Paragraph>
                                          </div>
                                        )}

                                        {/* API Sequence */}
                                        {analysis.api_sequence && analysis.api_sequence.length > 0 && (
                                          <div style={{ marginBottom: 12 }}>
                                            <Text strong>🔗 API Call Sequence:</Text>
                                            <div style={{ marginTop: 8, paddingLeft: 12 }}>
                                              {analysis.api_sequence.map((api, idx) => (
                                                <Tag key={idx} style={{ marginBottom: 4 }}>
                                                  {api}
                                                </Tag>
                                              ))}
                                            </div>
                                          </div>
                                        )}

                                        {/* Action Sequence */}
                                        {analysis.action_sequence && analysis.action_sequence.length > 0 && (
                                          <div style={{ marginBottom: 12 }}>
                                            <Text strong>⚡ Action Sequence:</Text>
                                            <div style={{ marginTop: 8, paddingLeft: 12 }}>
                                              {analysis.action_sequence.map((action, idx) => (
                                                <div key={idx} style={{ marginBottom: 4 }}>
                                      <Text code style={{ fontSize: '11px' }}>
                                                    {idx + 1}. {action}
                                      </Text>
                                    </div>
                                  ))}
                                            </div>
                                          </div>
                                        )}

                                        {/* Object Sequence */}
                                        {analysis.object_sequence && analysis.object_sequence.length > 0 && (
                                          <div style={{ marginBottom: 12 }}>
                                            <Text strong>📦 Object Sequence:</Text>
                                            <div style={{ marginTop: 8, paddingLeft: 12 }}>
                                              {analysis.object_sequence.map((obj, idx) => (
                                                <Tag key={idx} color="cyan" style={{ marginBottom: 4 }}>
                                                  {obj}
                                                </Tag>
                                              ))}
                                            </div>
                                          </div>
                                        )}

                                        {/* Matched Patterns */}
                                        {analysis.matched_patterns && analysis.matched_patterns.length > 0 && (
                                          <div style={{ marginBottom: 12 }}>
                                            <Text strong>🎯 Matched Patterns ({analysis.matched_patterns.length}):</Text>
                                            <div style={{ marginTop: 8, paddingLeft: 12 }}>
                                              {analysis.matched_patterns.map((pattern, idx) => (
                                                <div key={idx} style={{ marginBottom: 6 }}>
                                                  <Text code style={{ fontSize: '11px', color: '#cf1322' }}>
                                                    {Array.isArray(pattern) ? pattern.join(' → ') : pattern}
                                    </Text>
                                                </div>
                                              ))}
                                            </div>
                                          </div>
                                        )}

                                        {/* Intention Sequence */}
                                        {analysis.intention_sequence && analysis.intention_sequence.length > 0 && (
                                          <div style={{ marginBottom: 12 }}>
                                            <Text strong>🎯 Intention Sequence:</Text>
                                            <div style={{ marginTop: 8, paddingLeft: 12 }}>
                                              {analysis.intention_sequence.map((intention, idx) => (
                                                <Tag key={idx} color="purple" style={{ marginBottom: 4 }}>
                                                  {intention}
                                                </Tag>
                                              ))}
                                </div>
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

                    {/* Benign Files Section */}
                    {benignFiles.length > 0 && (
                      <div>
                        <Alert
                          message={`✅ ${benignFiles.length} benign file(s) analyzed`}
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

          {/* No files analyzed */}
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
          background: '#1e1e1e',
          color: '#d4d4d4',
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
      const data = await getPkgGuardPackageDetail(packageName, version, packageManager)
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

  // Get PyGuard result color (0=benign, 1=malicious, 2=timeout, 3=error)
  const getPyGuardResultColor = (result) => {
    if (result === 1) return 'red'      // malicious
    if (result === 0) return 'green'    // benign
    if (result === 2) return 'orange'   // timeout
    if (result === 3) return 'volcano'  // error
    return 'default'                     // undefined/null
  }

  // Get PyGuard result text (0=benign, 1=malicious, 2=timeout, 3=error)
  const getPyGuardResultText = (result) => {
    if (result === 1) return 'MALICIOUS'
    if (result === 0) return 'BENIGN'
    if (result === 2) return 'TIMEOUT'
    if (result === 3) return 'ERROR'
    return 'UNKNOWN'
  }

  // Get tool result icon (0=benign, 1=malicious, 2=timeout, 3=error)
  const getToolResultIcon = (result) => {
    if (result === 1) return <BugOutlined style={{ color: '#ff4d4f' }} />
    if (result === 0) return <SafetyCertificateOutlined style={{ color: '#52c41a' }} />
    if (result === 2) return <ClockCircleOutlined style={{ color: '#faad14' }} />
    if (result === 3) return <ExclamationCircleOutlined style={{ color: '#ff4d4f' }} />
    return <ExclamationCircleOutlined style={{ color: '#8c8c8c' }} />
  }

  // Get tool result text (0=benign, 1=malicious, 2=timeout, 3=error)
  const getToolResultText = (result) => {
    if (result === 1) return 'Malicious'
    if (result === 0) return 'Benign'
    if (result === 2) return 'Timeout'
    if (result === 3) return 'Error'
    return 'Unknown'
  }

  // Get tool result color (0=benign, 1=malicious, 2=timeout, 3=error)
  const getToolResultColor = (result) => {
    if (result === 1) return 'red'
    if (result === 0) return 'green'
    if (result === 2) return 'orange'
    if (result === 3) return 'volcano'
    return 'default'
  }

  // Format tool name for display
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

  // Extract PyGuard statistics from report (Updated for new data structure)
  const getPyGuardStats = () => {
    const pyguardTool = packageData.tool_details?.find(t => t.tool_name === 'pyguard')
    if (!pyguardTool || !pyguardTool.report) {
      return null
    }

    try {
      const report = typeof pyguardTool.report === 'string' ? JSON.parse(pyguardTool.report) : pyguardTool.report
      
      // Use new data structure fields
      return {
        maxConfidence: report.max_risk_level === 'high' ? 1.0 : report.max_risk_level === 'medium' ? 0.7 : 0.3,
        maxRiskLevel: report.max_risk_level || 'low',
        maliciousFileCount: report.malicious_file_count || 0,
        totalMaliciousSlices: report.file_results?.reduce((sum, file) => sum + (file.malicious_slice_count || 0), 0) || 0,
        totalFilesAnalyzed: report.total_files_analyzed || 0,
        packagePurpose: report.package_purpose,
        packageFeatures: report.package_features
      }
    } catch (e) {
      console.error('Failed to parse PyGuard stats:', e)
      return null
    }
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
              onClick={() => navigate(-1)}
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
        <div className="detail-header-inner">
          <Space align="center">
            <Button
              type="text"
              icon={<ArrowLeftOutlined />}
              onClick={() => navigate(-1)}
              style={{ color: 'white' }}
            >
              Back to Packages
            </Button>
            <Title level={2} style={{ color: 'white', margin: 0 }}>
              🔍 Package Detection Report
            </Title>
          </Space>
        </div>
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
                    <Tag color={getPyGuardResultColor(packageData.detection_results?.pyguard)} style={{ fontSize: '14px' }}>
                      {getPyGuardResultText(packageData.detection_results?.pyguard)}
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

            {/* Primary Detection Results - Main Section */}
            {packageData.tool_details && packageData.tool_details.find(t => t.tool_name === 'pyguard') && (
              <Card
                className="section-card pyguard-main-card"
                title={
                  <Space>
                    <BugOutlined style={{ fontSize: '18px' }} />
                    <Text strong style={{ fontSize: '16px' }}>Our Tool Detection Results</Text>
                    {packageData.detection_results && packageData.detection_results.pyguard !== undefined && (
                      <Tag color={getToolResultColor(packageData.detection_results.pyguard)} style={{ fontSize: '14px' }}>
                        {getToolResultText(packageData.detection_results.pyguard)}
                      </Tag>
                    )}
                  </Space>
                }
              >
                {(() => {
                  const pyguardTool = packageData.tool_details.find(t => t.tool_name === 'pyguard')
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
                        {packageData.execution_times && packageData.execution_times.pyguard && (
                          <Col span={8}>
                            <Statistic
                              title="Execution Time"
                              value={packageData.execution_times.pyguard.toFixed(2)}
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
                          {renderPyGuardReport(pyguardTool.report)}
                        </div>
                      )}
                    </div>
                  )
                })()}
              </Card>
            )}

            {/* Other Tool Detection Results - Show all tools when pyguard fails, otherwise only malicious */}
            {packageData.tool_details && packageData.tool_details.filter(t => t.tool_name !== 'pyguard').length > 0 && (
            <Card
              className="section-card other-tools-card"
              title={
                <Space>
                  <ThunderboltOutlined />
                    <Text>Other Detection Tools</Text>
                    {(() => {
                      const otherTools = packageData.tool_details.filter(t => t.tool_name !== 'pyguard')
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
                  {packageData.tool_details
                    .filter(t => t.tool_name !== 'pyguard')
                    .sort((a, b) => b.result - a.result)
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
                          {packageData.execution_times && packageData.execution_times[tool.tool_name] && (
                            <Text type="secondary" style={{ fontSize: '12px' }}>
                              ({packageData.execution_times[tool.tool_name].toFixed(2)}s)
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
                        <Descriptions.Item label="Detection Time">
                          {new Date(tool.detection_time).toLocaleString()}
                        </Descriptions.Item>
                      </Descriptions>
                      
                      {tool.report && (
                        <>
                            <Divider orientation="left">Detection Report</Divider>
                          <div className="tool-report">
                              {tool.tool_name === 'guarddog' && renderGuarddogReport(tool.report)}
                              {tool.tool_name === 'bandit4mal' && renderBanditReport(tool.report)}
                              {tool.tool_name === 'ossgadget' && renderOSSGadgetReport(tool.report)}
                              {tool.tool_name === 'pypiwarehouse' && renderPyPIWarehouseReport(tool.report)}
                              {!['guarddog', 'bandit4mal', 'ossgadget', 'pypiwarehouse'].includes(tool.tool_name) && (
                              <pre className="tool-report-raw">
                                {tool.report}
                              </pre>
                            )}
                          </div>
                          <Collapse
                            size="small"
                            style={{ marginTop: 12 }}
                            items={[{
                              key: 'raw',
                              label: <Text type="secondary" style={{ fontSize: '12px' }}>View Full Raw Report</Text>,
                              children: (
                                <pre className="tool-report-raw">
                                  {tool.report}
                                </pre>
                              )
                            }]}
                          />
                        </>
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
              {(() => {
                const pyguardStats = getPyGuardStats()

                // If pyguard stats are not available, show error state
                if (!pyguardStats) {
                  const pyguardResult = packageData.detection_results?.pyguard
                  return (
                    <div style={{ textAlign: 'center', padding: '20px' }}>
                      <ExclamationCircleOutlined style={{ fontSize: '48px', color: pyguardResult === 3 ? '#ff4d4f' : '#8c8c8c', marginBottom: '16px' }} />
                      <div style={{ fontSize: '16px', color: '#595959', marginBottom: '8px' }}>
                        {pyguardResult === 3 ? 'Our Method Detection Failed' : 'Our Method Data Not Available'}
                      </div>
                      <Text type="secondary">
                        {pyguardResult === 3 ? 'An error occurred during detection. Please check other tool results below.' : 'No detailed analysis available for this package.'}
                      </Text>
                    </div>
                  )
                }

                const confidencePercent = Math.round(pyguardStats.maxConfidence * 100)
                const confidenceColor = confidencePercent > 70 ? '#ff4d4f' : confidencePercent > 40 ? '#faad14' : '#52c41a'

                return (
                  <>
              <div style={{ textAlign: 'center', marginBottom: 24 }}>
                <Progress
                  type="circle"
                        percent={confidencePercent}
                        strokeColor={confidenceColor}
                  width={120}
                  format={(percent) => (
                    <div>
                            <div style={{ fontSize: '32px', fontWeight: 'bold' }}>{percent}%</div>
                            <div style={{ fontSize: '12px', color: '#8c8c8c' }}>Confidence</div>
                    </div>
                  )}
                />
              </div>

              <Divider />

              <Row gutter={[16, 16]}>
                <Col span={12}>
                  <Statistic
                          title="Risk Level"
                          value={pyguardStats.maxRiskLevel.toUpperCase()}
                          valueStyle={{
                            color: pyguardStats.maxRiskLevel === 'high' ? '#ff4d4f' :
                                   pyguardStats.maxRiskLevel === 'medium' ? '#faad14' : '#52c41a',
                            fontSize: '18px'
                          }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                          title="Malicious Files"
                          value={pyguardStats.maliciousFileCount}
                          suffix={`/ ${pyguardStats.totalFilesAnalyzed}`}
                          prefix={<BugOutlined />}
                          valueStyle={{ color: '#ff4d4f' }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                          title="Total Slices"
                          value={pyguardStats.totalMaliciousSlices}
                          prefix={<ExclamationCircleOutlined />}
                          valueStyle={{ color: '#ff4d4f' }}
                  />
                </Col>
                <Col span={12}>
                  <Statistic
                          title="Analyzed Files"
                          value={pyguardStats.totalFilesAnalyzed}
                          prefix={<FileTextOutlined />}
                          valueStyle={{ color: '#1890ff' }}
                  />
                </Col>
              </Row>
                  </>
                )
              })()}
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
                  {Object.entries(packageData.detection_results)
                    .sort(([toolA], [toolB]) => {
                      // Our Method (pyguard) always comes first
                      if (toolA.toUpperCase() === 'PYGUARD') return -1;
                      if (toolB.toUpperCase() === 'PYGUARD') return 1;
                      // Others sorted alphabetically
                      return toolA.localeCompare(toolB);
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

