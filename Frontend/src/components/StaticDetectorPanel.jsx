import React from 'react'
import { Card, Tag, Typography, Table, Space, Alert, Descriptions, Tooltip } from 'antd'
import { ThunderboltOutlined, FileTextOutlined, ExperimentOutlined } from '@ant-design/icons'

const { Text } = Typography

// Colours for pkg-detector verdicts
const VERDICT_COLOR = {
  BLOCK: 'red',
  REVIEW: 'orange',
  FILTERED: 'green',
  ALLOW: 'green',
  ERROR: 'default',
}

const VERDICT_HINT = {
  BLOCK: 'High-precision rule hit; sent to the analyst, which may clear it if it judges the package benign.',
  REVIEW: 'ML score ≥ 0.9 or a review-rule hit; sent to the analyst, which may clear it.',
  FILTERED: 'Was BLOCK or REVIEW; the analyst judged it benign with high confidence, so the flag was cleared.',
  ALLOW: 'Static tiers found nothing; the analyst did not run.',
  ERROR: 'Archive could not be parsed.',
}

/**
 * Decision-path panel for PyGuard v2 reports.
 *
 * report.static_detector  – pkg-detector tiers 1-2 (rules, ML score, evidence) and the
 *                           analyst hand-off outcome (llm_error / filtered_reason / disagreement)
 * report.selected_files   – files handed to the legacy LLM+RAG analyst
 * report.llm_stage_failures – which files failed in slicing / RAG judgement
 * report.file_results     – legacy analyst per-file results (rendered elsewhere)
 */
const StaticDetectorPanel = ({ report }) => {
  const sd = report?.static_detector
  if (!sd) return null

  const detectedBy = sd.detected_by || []
  const rules = detectedBy.filter(d => d !== 'ml').map(d => d.replace(/^(rule|review_rule):/, ''))
  const mlFlagged = detectedBy.includes('ml')
  const evidence = sd.evidence || []
  const failures = report.llm_stage_failures || {}
  const failedFiles = [...(failures.slicing || []), ...(failures.rag_judgement || []), ...(failures.file_errors || [])]
  const analysed = report.file_results || []
  const analystRan = analysed.length > 0
  const analystMalicious = analysed.filter(f => f.is_malicious).length
  const finalMalicious = !!report.is_package_malicious

  // One-sentence explanation of how the final verdict was reached
  let outcome
  if (sd.verdict === 'ALLOW') {
    outcome = 'Static tiers passed the package; no LLM analysis was needed.'
  } else if (sd.verdict === 'FILTERED') {
    outcome = `Static tiers flagged it as ${sd.verdict_before_llm || 'REVIEW'}, the analyst judged it benign (confidence ${sd.llm_confidence ?? '?'}) and cleared the flag.`
  } else if (sd.llm_error && sd.verdict === 'REVIEW') {
    outcome = `Static tiers flagged it as REVIEW; the analyst could not complete (${sd.llm_error}). Recorded as ERROR (analysis incomplete) — not a malicious vote; a rescan will re-run it.`
  } else if (sd.llm_error) {
    outcome = `Static tiers flagged it as ${sd.verdict}; the analyst could not complete (${sd.llm_error}), so the static verdict was kept.`
  } else if (sd.verdict === 'BLOCK' && sd.llm_disagrees) {
    outcome = 'Static tiers BLOCKED it; the analyst judged it benign but below the clearing confidence, so the BLOCK was kept.'
  } else if (analystRan && analystMalicious > 0) {
    outcome = `Static tiers flagged it as ${sd.verdict} and the analyst confirmed malicious behaviour in ${analystMalicious} file(s).`
  } else if (analystRan) {
    outcome = `Static tiers flagged it as ${sd.verdict}; the analyst found nothing malicious but its confidence was below the clearing threshold.`
  } else {
    outcome = `Static tiers flagged it as ${sd.verdict}.`
  }

  const evidenceColumns = [
    { title: 'Kind', dataIndex: 'kind', key: 'kind', width: 130, render: k => <Tag>{k}</Tag> },
    { title: 'File', dataIndex: 'file', key: 'file', ellipsis: true, render: f => <Text code style={{ fontSize: 12 }}>{f}</Text> },
    { title: 'Line', dataIndex: 'line', key: 'line', width: 70 },
    { title: 'Code', dataIndex: 'code', key: 'code', ellipsis: true, render: c => <Text code style={{ fontSize: 12 }}>{c}</Text> },
  ]

  return (
    <Card
      size="small"
      style={{ marginBottom: 16, background: '#fffbe6', borderColor: '#faad14' }}
      title={
        <Space>
          <ThunderboltOutlined style={{ color: '#faad14' }} />
          <Text strong style={{ color: '#ad6800' }}>Decision Path (static tiers → LLM analyst)</Text>
        </Space>
      }
    >
      <Alert
        type={report.analysis_incomplete ? 'warning' : finalMalicious ? 'error' : 'success'}
        showIcon
        style={{ marginBottom: 12 }}
        message={<Text strong>Final: {report.analysis_incomplete ? 'ANALYSIS INCOMPLETE (error)' : finalMalicious ? 'MALICIOUS' : 'BENIGN'}</Text>}
        description={outcome}
      />

      <Descriptions size="small" column={2} bordered style={{ marginBottom: 12 }}>
        <Descriptions.Item label="Static verdict">
          <Tooltip title={VERDICT_HINT[sd.verdict]}>
            <Tag color={VERDICT_COLOR[sd.verdict] || 'default'}>{sd.verdict}</Tag>
          </Tooltip>
          {sd.verdict_before_llm && (
            <Text type="secondary" style={{ fontSize: 12 }}> (was {sd.verdict_before_llm} before the analyst)</Text>
          )}
        </Descriptions.Item>
        <Descriptions.Item label="ML score">
          <Text strong style={{ color: (sd.score ?? 0) >= 0.9 ? '#cf1322' : '#389e0d' }}>
            {sd.score !== undefined && sd.score !== null ? Number(sd.score).toFixed(4) : 'n/a'}
          </Text>
          <Text type="secondary" style={{ fontSize: 12 }}> (≥ 0.9 → REVIEW){mlFlagged ? ' — triggered' : ''}</Text>
        </Descriptions.Item>
        <Descriptions.Item label="Rules fired" span={2}>
          {rules.length === 0 ? <Text type="secondary">none</Text> : (
            <Space wrap>
              {rules.map(r => (
                <Tag key={r} color={r.startsWith('S') ? 'red' : 'orange'}>{r}</Tag>
              ))}
            </Space>
          )}
          {sd.reason && sd.reason_source === 'static' && (
            <div><Text type="secondary" style={{ fontSize: 12 }}>{sd.reason}</Text></div>
          )}
        </Descriptions.Item>
        <Descriptions.Item label="Analyst input" span={2}>
          {report.selected_files && report.selected_files.length > 0 ? (
            <Space direction="vertical" size={0}>
              {report.selected_files.map(f => {
                const wasAnalysed = analysed.some(a => a.file_path === f)
                const failed = failedFiles.includes(f)
                return (
                  <Text key={f} code style={{ fontSize: 12 }}>
                    {f}
                    {failed ? <Tag color="volcano" style={{ marginLeft: 6 }}>LLM failed</Tag>
                      : wasAnalysed ? <Tag color="green" style={{ marginLeft: 6 }}>analysed</Tag>
                        : <Tag style={{ marginLeft: 6 }}>not analysed</Tag>}
                  </Text>
                )
              })}
              {report.readme_included && <Text type="secondary" style={{ fontSize: 12 }}>+ {report.readme_included} (package understanding)</Text>}
            </Space>
          ) : <Text type="secondary">analyst not invoked</Text>}
        </Descriptions.Item>
        {(sd.llm_error || sd.filtered_reason || sd.llm_disagrees) && (
          <Descriptions.Item label="Analyst outcome" span={2}>
            {sd.llm_error && <div><Tag color="volcano">error</Tag> <Text style={{ fontSize: 12 }}>{sd.llm_error}</Text></div>}
            {sd.filtered_reason && <div><Tag color="green">cleared</Tag> <Text style={{ fontSize: 12 }}>{sd.filtered_reason}</Text></div>}
            {sd.llm_disagrees && !sd.filtered_reason && (
              <div><Tag color="gold">disagrees</Tag> <Text style={{ fontSize: 12 }}>analyst judged benign; verdict kept</Text></div>
            )}
          </Descriptions.Item>
        )}
        {sd.reason && sd.reason_source === 'llm' && (
          <Descriptions.Item label="Analyst summary" span={2}>
            <Text style={{ fontSize: 12 }}>{sd.reason}</Text>
          </Descriptions.Item>
        )}
      </Descriptions>

      {evidence.length > 0 && (
        <div>
          <Space style={{ marginBottom: 6 }}>
            <FileTextOutlined />
            <Text strong>Static evidence ({evidence.length})</Text>
            <Text type="secondary" style={{ fontSize: 12 }}>indicator hits used to pick files for the analyst; not a verdict by themselves</Text>
          </Space>
          <Table
            size="small"
            pagination={evidence.length > 8 ? { pageSize: 8, size: 'small' } : false}
            columns={evidenceColumns}
            dataSource={evidence.map((e, i) => ({ key: i, ...e }))}
            scroll={{ x: true }}
          />
        </div>
      )}

      {analystRan && (
        <div style={{ marginTop: 10 }}>
          <Space>
            <ExperimentOutlined />
            <Text type="secondary" style={{ fontSize: 12 }}>
              Analyst (LLM + RAG) analysed {analysed.length} file(s): {analystMalicious} malicious
              {failedFiles.length > 0 ? `, ${failedFiles.length} failed` : ''} — per-file details below.
            </Text>
          </Space>
        </div>
      )}
    </Card>
  )
}

export default StaticDetectorPanel
