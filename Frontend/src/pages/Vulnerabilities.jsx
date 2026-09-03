import React, { useState, useEffect } from 'react'
import {
  Table, Card, Row, Col, Statistic, Input, Select, Tag, Typography,
  Drawer, Space, Empty, Descriptions, Button
} from 'antd'
import { SearchOutlined, SafetyOutlined } from '@ant-design/icons'
import { getVulnAdvisories, getVulnStatistics, getVulnAdvisoryDetail } from '../services/api'

const { Title, Text, Paragraph } = Typography
const { Option } = Select

// CVSS v3 base severity band from the vector's score, best-effort.
const severityFromCvss = (severityArr) => {
  if (!Array.isArray(severityArr)) return null
  for (const s of severityArr) {
    const score = s?.score || ''
    // score may be a CVSS vector string; map by embedded metrics is hard, so
    // fall back to any numeric found, else the vector's overall label if present
    const m = String(score).match(/(\d+\.\d+)/)
    if (m) {
      const v = parseFloat(m[1])
      if (v >= 9) return { label: 'Critical', color: 'red' }
      if (v >= 7) return { label: 'High', color: 'volcano' }
      if (v >= 4) return { label: 'Medium', color: 'orange' }
      if (v > 0) return { label: 'Low', color: 'gold' }
    }
  }
  return null
}

const sourceTag = (src) =>
  src === 'osv' ? <Tag color="blue">OSV</Tag>
  : src === 'snyk' ? <Tag color="purple">Snyk</Tag>
  : <Tag>{src}</Tag>

const Vulnerabilities = () => {
  const [rows, setRows] = useState([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(false)
  const [stats, setStats] = useState(null)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [q, setQ] = useState('')
  const [ecosystem, setEcosystem] = useState('')
  const [source, setSource] = useState('')
  const [detail, setDetail] = useState(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const fetchStats = async () => {
    try {
      const res = await getVulnStatistics()
      setStats(res.data)
    } catch (e) { console.error(e) }
  }

  const fetchRows = async (p = page, ps = pageSize) => {
    setLoading(true)
    try {
      const params = { page: p, page_size: ps }
      if (q) params.q = q
      if (ecosystem) params.ecosystem = ecosystem
      if (source) params.source = source
      const res = await getVulnAdvisories(params)
      setRows(res.data || [])
      setTotal(res.total || 0)
      setPage(res.page || p)
    } catch (e) {
      console.error(e); setRows([]); setTotal(0)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { fetchStats() }, [])
  useEffect(() => { fetchRows(1, pageSize) /* eslint-disable-next-line */ }, [ecosystem, source])

  const onSearch = () => { setPage(1); fetchRows(1, pageSize) }

  const openDetail = async (vulnId) => {
    setDrawerOpen(true); setDetail(null)
    try {
      const res = await getVulnAdvisoryDetail(vulnId)
      setDetail(res.data)
    } catch (e) { console.error(e) }
  }

  const columns = [
    {
      title: 'Vulnerability ID', dataIndex: 'vuln_id', key: 'vuln_id', width: 260,
      render: (id) => (
        <a onClick={() => openDetail(id)}>
          <Text code copyable style={{ fontSize: '12px', whiteSpace: 'nowrap' }}>{id}</Text>
        </a>
      )
    },
    {
      title: 'Package', dataIndex: 'package_names', key: 'package_names', width: 200,
      render: (pkgs) => (pkgs && pkgs.length)
        ? <Text style={{ whiteSpace: 'nowrap' }}>{pkgs[0]}{pkgs.length > 1 ? ` +${pkgs.length - 1}` : ''}</Text>
        : <Text type="secondary">-</Text>
    },
    {
      title: 'Ecosystem', dataIndex: 'ecosystems', key: 'ecosystems', width: 130,
      render: (ecos) => (ecos || []).map(e => <Tag key={e}>{e}</Tag>)
    },
    {
      title: 'CVE / Aliases', dataIndex: 'aliases', key: 'aliases', width: 180,
      render: (al) => (al && al.length)
        ? <Text style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{al.slice(0, 2).join(', ')}{al.length > 2 ? '…' : ''}</Text>
        : <Text type="secondary">-</Text>
    },
    {
      title: 'Severity', key: 'severity', width: 110,
      render: (_, r) => {
        const s = severityFromCvss(r.severity)
        return s ? <Tag color={s.color}>{s.label}</Tag> : <Text type="secondary">-</Text>
      }
    },
    { title: 'Source', dataIndex: 'source', key: 'source', width: 90, render: sourceTag },
    {
      title: 'Summary', dataIndex: 'summary', key: 'summary', ellipsis: true,
      render: (s) => <Text ellipsis style={{ maxWidth: 360 }}>{s || '-'}</Text>
    },
    {
      title: 'Published', dataIndex: 'published', key: 'published', width: 120,
      render: (v) => <Text style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{v ? String(v).slice(0, 10) : '-'}</Text>
    },
  ]

  return (
    <div style={{ padding: 24 }}>
      <Title level={3}><SafetyOutlined /> Vulnerability Database</Title>
      <Paragraph type="secondary">
        Public vulnerability advisories (CVE / GHSA / PYSEC / SNYK) aggregated from OSV and Snyk —
        separate from the malicious-package database.
      </Paragraph>

      <Row gutter={16} style={{ marginBottom: 16 }}>
        <Col xs={12} sm={6}><Card><Statistic title="Total advisories" value={stats?.total || 0} /></Card></Col>
        <Col xs={12} sm={6}><Card><Statistic title="From OSV" value={stats?.by_source?.osv || 0} valueStyle={{ color: '#1677ff' }} /></Card></Col>
        <Col xs={12} sm={6}><Card><Statistic title="From Snyk" value={stats?.by_source?.snyk || 0} valueStyle={{ color: '#722ed1' }} /></Card></Col>
        <Col xs={12} sm={6}><Card><Statistic title="Ecosystems" value={stats?.by_ecosystem?.length || 0} /></Card></Col>
      </Row>

      <Card size="small" style={{ marginBottom: 16 }}>
        <Space wrap>
          <Input
            placeholder="Search package / CVE / ID / summary"
            value={q} onChange={(e) => setQ(e.target.value)} onPressEnter={onSearch}
            style={{ width: 320 }} allowClear prefix={<SearchOutlined />}
          />
          <Select placeholder="Ecosystem" value={ecosystem || undefined} allowClear
            style={{ width: 150 }} onChange={(v) => setEcosystem(v || '')}>
            {(stats?.by_ecosystem || []).map(e =>
              <Option key={e.ecosystem} value={e.ecosystem}>{e.ecosystem} ({e.count})</Option>)}
          </Select>
          <Select placeholder="Source" value={source || undefined} allowClear
            style={{ width: 130 }} onChange={(v) => setSource(v || '')}>
            <Option value="osv">OSV</Option>
            <Option value="snyk">Snyk</Option>
          </Select>
          <Button type="primary" icon={<SearchOutlined />} onClick={onSearch}>Search</Button>
        </Space>
      </Card>

      <Card size="small">
        <Table
          rowKey="vuln_id" size="small" loading={loading}
          columns={columns} dataSource={rows}
          scroll={{ x: 'max-content' }}
          locale={{ emptyText: <Empty description="No advisories" /> }}
          pagination={{
            current: page, pageSize, total, showSizeChanger: true,
            pageSizeOptions: ['20', '50', '100'],
            showTotal: (t) => `${t.toLocaleString()} advisories`,
            onChange: (p, ps) => { setPage(p); setPageSize(ps); fetchRows(p, ps) },
          }}
        />
      </Card>

      <Drawer
        title={detail?.vuln_id || 'Advisory'} width={640}
        open={drawerOpen} onClose={() => setDrawerOpen(false)}
      >
        {!detail ? <Empty description="Loading…" /> : (
          <Descriptions column={1} bordered size="small">
            <Descriptions.Item label="ID">
              <Text code copyable>{detail.vuln_id}</Text> {sourceTag(detail.source)}
            </Descriptions.Item>
            <Descriptions.Item label="Aliases">{(detail.aliases || []).join(', ') || '-'}</Descriptions.Item>
            <Descriptions.Item label="Summary">{detail.summary || '-'}</Descriptions.Item>
            <Descriptions.Item label="Ecosystems">{(detail.ecosystems || []).map(e => <Tag key={e}>{e}</Tag>)}</Descriptions.Item>
            <Descriptions.Item label="Packages">{(detail.package_names || []).join(', ') || '-'}</Descriptions.Item>
            <Descriptions.Item label="Affected">
              {(detail.affected || []).map((a, i) => (
                <div key={i} style={{ marginBottom: 6 }}>
                  <b>{a.name}</b> ({a.ecosystem})
                  {a.ranges && a.ranges.length > 0 && (
                    <div style={{ fontSize: 12, color: '#888' }}>
                      {a.ranges.map((r, j) => (
                        <span key={j}>{(r.events || []).map(ev =>
                          Object.entries(ev).map(([k, v]) => `${k}:${v}`).join(' ')).join(' → ')}; </span>
                      ))}
                    </div>
                  )}
                  {a.versions && a.versions.length > 0 && (
                    <div style={{ fontSize: 12, color: '#888' }}>versions: {a.versions.slice(0, 12).join(', ')}{a.versions.length > 12 ? '…' : ''}</div>
                  )}
                </div>
              ))}
            </Descriptions.Item>
            <Descriptions.Item label="Severity">
              {(detail.severity || []).map((s, i) => <div key={i} style={{ fontSize: 12 }}>{s.type}: {s.score}</div>)}
              {(!detail.severity || detail.severity.length === 0) && '-'}
            </Descriptions.Item>
            <Descriptions.Item label="References">
              {(detail.references || []).slice(0, 10).map((r, i) => (
                <div key={i}><a href={r.url} target="_blank" rel="noreferrer">{r.type || 'link'}: {r.url}</a></div>
              ))}
            </Descriptions.Item>
            <Descriptions.Item label="Published">{detail.published || '-'}</Descriptions.Item>
            <Descriptions.Item label="Modified">{detail.modified || '-'}</Descriptions.Item>
          </Descriptions>
        )}
      </Drawer>
    </div>
  )
}

export default Vulnerabilities
