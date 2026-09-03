import React, { useState, useEffect } from 'react'
import {
  Table, Card, Row, Col, Statistic, Input, Select, Tag, Typography,
  Drawer, Space, Empty, Descriptions, Button
} from 'antd'
import {
  SearchOutlined, SafetyOutlined, DatabaseOutlined,
  AppstoreOutlined, GlobalOutlined, BugOutlined, ReloadOutlined
} from '@ant-design/icons'
import { getVulnAdvisories, getVulnStatistics, getVulnAdvisoryDetail } from '../services/api'
import './Vulnerabilities.css'

const { Text } = Typography
const { Option } = Select

// CVSS v3 base severity band, best-effort from any numeric in the vector/score.
const severityFromCvss = (severityArr) => {
  if (!Array.isArray(severityArr)) return null
  for (const s of severityArr) {
    const m = String(s?.score || '').match(/(\d+\.\d+)/)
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
  src === 'osv' ? <Tag color="blue" style={{ margin: 0 }}>OSV</Tag>
  : src === 'snyk' ? <Tag color="purple" style={{ margin: 0 }}>Snyk</Tag>
  : <Tag style={{ margin: 0 }}>{src}</Tag>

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

  const fetchRows = async (p = page, ps = pageSize, filters = {}) => {
    setLoading(true)
    try {
      const params = { page: p, page_size: ps }
      const useQ = 'q' in filters ? filters.q : q
      const useEco = 'ecosystem' in filters ? filters.ecosystem : ecosystem
      const useSrc = 'source' in filters ? filters.source : source
      if (useQ) params.q = useQ
      if (useEco) params.ecosystem = useEco
      if (useSrc) params.source = useSrc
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

  useEffect(() => { fetchStats(); fetchRows(1, 20) /* eslint-disable-next-line */ }, [])

  const onSearch = () => { setPage(1); fetchRows(1, pageSize) }

  const onReset = () => {
    setQ(''); setEcosystem(''); setSource(''); setPage(1)
    fetchRows(1, pageSize, { q: '', ecosystem: '', source: '' })
  }

  const openDetail = async (vulnId) => {
    setDrawerOpen(true); setDetail(null)
    try {
      const res = await getVulnAdvisoryDetail(vulnId)
      setDetail(res.data)
    } catch (e) { console.error(e) }
  }

  const columns = [
    {
      title: 'Vulnerability ID', dataIndex: 'vuln_id', key: 'vuln_id', width: 250,
      render: (id) => (
        <a onClick={() => openDetail(id)}>
          <Text code copyable style={{ fontSize: '12px', whiteSpace: 'nowrap' }}>{id}</Text>
        </a>
      )
    },
    {
      title: 'Package', dataIndex: 'package_names', key: 'package_names', width: 190,
      render: (pkgs) => (pkgs && pkgs.length)
        ? <span style={{ fontWeight: 600, color: '#2d3748', whiteSpace: 'nowrap' }}>
            {pkgs[0]}{pkgs.length > 1 ? ` +${pkgs.length - 1}` : ''}
          </span>
        : <Text type="secondary">-</Text>
    },
    {
      title: 'Ecosystem', dataIndex: 'ecosystems', key: 'ecosystems', width: 120,
      render: (ecos) => (ecos || []).slice(0, 2).map(e => <Tag key={e}>{e}</Tag>)
    },
    {
      title: 'CVE', dataIndex: 'aliases', key: 'aliases', width: 170,
      render: (al) => {
        const cve = (al || []).find(a => a.startsWith('CVE-')) || (al || [])[0]
        return cve
          ? <span style={{ color: '#64748b', fontSize: 12, whiteSpace: 'nowrap' }}>{cve}{(al || []).length > 1 ? ` +${al.length - 1}` : ''}</span>
          : <Text type="secondary">-</Text>
      }
    },
    {
      title: 'Severity', key: 'severity', width: 100,
      render: (_, r) => {
        const s = severityFromCvss(r.severity)
        return s ? <Tag color={s.color} style={{ margin: 0 }}>{s.label}</Tag> : <Text type="secondary">-</Text>
      }
    },
    { title: 'Source', dataIndex: 'source', key: 'source', width: 90, render: sourceTag },
    {
      title: 'Summary', dataIndex: 'summary', key: 'summary', ellipsis: true,
      render: (s) => <span style={{ color: '#64748b' }}>{s || '-'}</span>
    },
    {
      title: 'Published', dataIndex: 'published', key: 'published', width: 110,
      render: (v) => <span style={{ color: '#64748b', fontSize: 12, whiteSpace: 'nowrap' }}>{v ? String(v).slice(0, 10) : '-'}</span>
    },
  ]

  return (
    <div className="vuln-database">
      <div className="unified-hero">
        <h2 className="unified-hero-title">🔐 Vulnerability Database</h2>
        <p className="unified-hero-subtitle">Public vulnerability advisories across package ecosystems — separate from the malicious-package database</p>
        <div className="unified-hero-badge">
          <span className="unified-hero-badge-label">Powered by</span>
          <span className="unified-hero-badge-value">OSV + Snyk</span>
        </div>
      </div>

      <div className="database-content">
        {stats && (
          <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card className="stat-card">
                <Statistic
                  title="Total Advisories"
                  value={stats.total || 0}
                  prefix={<DatabaseOutlined />}
                  valueStyle={{ color: '#1890ff' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card className="stat-card">
                <Statistic
                  title="From OSV"
                  value={stats.by_source?.osv || 0}
                  prefix={<GlobalOutlined />}
                  valueStyle={{ color: '#52c41a' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card className="stat-card">
                <Statistic
                  title="From Snyk"
                  value={stats.by_source?.snyk || 0}
                  prefix={<BugOutlined />}
                  valueStyle={{ color: '#722ed1' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} md={12} lg={6}>
              <Card className="stat-card">
                <Statistic
                  title="Ecosystems"
                  value={stats.by_ecosystem?.length || 0}
                  prefix={<AppstoreOutlined />}
                  valueStyle={{ color: '#faad14' }}
                />
              </Card>
            </Col>
          </Row>
        )}

        <Card className="search-card">
          <Row gutter={[16, 16]}>
            <Col xs={24} sm={12} md={12} lg={8}>
              <Input
                placeholder="Search package / CVE / ID / summary..."
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onPressEnter={onSearch}
                allowClear
                prefix={<SearchOutlined />}
                style={{ width: '100%' }}
              />
            </Col>
            <Col xs={24} sm={12} md={6} lg={5}>
              <Select
                placeholder="Ecosystem"
                value={ecosystem || undefined}
                allowClear
                style={{ width: '100%' }}
                onChange={(v) => { setEcosystem(v || ''); setPage(1); fetchRows(1, pageSize, { ecosystem: v || '' }) }}
              >
                {(stats?.by_ecosystem || []).map(e => (
                  <Option key={e.ecosystem} value={e.ecosystem}>
                    {e.ecosystem} ({e.count.toLocaleString()})
                  </Option>
                ))}
              </Select>
            </Col>
            <Col xs={24} sm={12} md={6} lg={4}>
              <Select
                placeholder="Source"
                value={source || undefined}
                allowClear
                style={{ width: '100%' }}
                onChange={(v) => { setSource(v || ''); setPage(1); fetchRows(1, pageSize, { source: v || '' }) }}
              >
                <Option value="osv"><Tag color="blue" style={{ margin: 0 }}>OSV</Tag></Option>
                <Option value="snyk"><Tag color="purple" style={{ margin: 0 }}>Snyk</Tag></Option>
              </Select>
            </Col>
            <Col xs={24} sm={12} md={12} lg={7}>
              <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
                <Button type="primary" icon={<SearchOutlined />} onClick={onSearch}>Search</Button>
                <Button icon={<ReloadOutlined />} onClick={onReset}>Reset</Button>
              </Space>
            </Col>
          </Row>
        </Card>

        <Card className="table-card">
          <Table
            rowKey="vuln_id"
            size="small"
            loading={loading}
            columns={columns}
            dataSource={rows}
            scroll={{ x: 'max-content' }}
            locale={{ emptyText: <Empty description="No advisories found" /> }}
            pagination={{
              current: page,
              pageSize,
              total,
              showSizeChanger: true,
              pageSizeOptions: ['20', '50', '100'],
              showTotal: (t) => `${t.toLocaleString()} advisories`,
              onChange: (p, ps) => { setPage(p); setPageSize(ps); fetchRows(p, ps) },
            }}
          />
        </Card>
      </div>

      <Drawer
        title={detail?.vuln_id || 'Advisory'}
        width={640}
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
      >
        {!detail ? <Empty description="Loading…" /> : (
          <Descriptions column={1} bordered size="small">
            <Descriptions.Item label="ID">
              <Space>
                <Text code copyable>{detail.vuln_id}</Text>
                {sourceTag(detail.source)}
              </Space>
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
                          Object.entries(ev).map(([k, v]) => `${k}: ${v}`).join(' ')).join(' → ')}; </span>
                      ))}
                    </div>
                  )}
                  {a.versions && a.versions.length > 0 && (
                    <div style={{ fontSize: 12, color: '#888' }}>
                      versions: {a.versions.slice(0, 12).join(', ')}{a.versions.length > 12 ? '…' : ''}
                    </div>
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
