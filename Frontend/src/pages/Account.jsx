import React, { useEffect, useState } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import {
  Typography, Row, Col, Tag, Button, Table, Spin, Alert, Space, Progress, Empty
} from 'antd'
import {
  CloudUploadOutlined, SafetyCertificateOutlined, WarningOutlined, ThunderboltOutlined,
  CrownOutlined, GoogleOutlined, ClockCircleOutlined, RightOutlined, FileSearchOutlined,
  CheckCircleOutlined, SyncOutlined, DatabaseOutlined, AppstoreOutlined
} from '@ant-design/icons'
import { useAuth } from '../context/AuthContext.jsx'
import UserAvatar from '../components/UserAvatar.jsx'
import { getUserDetectStatistics, getUserUploads } from '../services/userDetectApi'
import './Account.css'

const { Text } = Typography

const fmtDate = (v) => {
  if (!v) return '-'
  const d = new Date(v)
  return isNaN(d.getTime()) ? '-' : d.toLocaleString()
}
const fmtDay = (v) => {
  if (!v) return '—'
  const d = new Date(v)
  return isNaN(d.getTime()) ? '—' : d.toLocaleDateString()
}

const Account = () => {
  const navigate = useNavigate()
  const { isAuthenticated, user, loading: authLoading } = useAuth()

  const [stats, setStats] = useState(null)
  const [uploads, setUploads] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (!isAuthenticated) return
    const load = async () => {
      setLoading(true)
      try {
        const [s, u] = await Promise.allSettled([
          getUserDetectStatistics(),
          getUserUploads({ limit: 8 }),
        ])
        if (s.status === 'fulfilled') setStats(s.value)
        if (u.status === 'fulfilled') setUploads(u.value?.uploads || [])
      } finally {
        setLoading(false)
      }
    }
    load()
  }, [isAuthenticated])

  if (authLoading) {
    return <div className="account-page"><div className="account-center"><Spin size="large" /></div></div>
  }
  if (!isAuthenticated) {
    return (
      <div className="account-page">
        <div className="account-content">
          <Alert
            className="account-guard"
            type="info"
            showIcon
            message="Sign in required"
            description="Please sign in to view your account and detection statistics."
            action={<Button type="primary" onClick={() => navigate('/login')}>Sign in</Button>}
          />
        </div>
      </div>
    )
  }

  const quota = stats?.detection_quota ?? user?.detection_quota ?? 0
  const viewLimit = user?.view_limit ?? 500
  const totalUploads = stats?.total_uploads ?? 0
  const malicious = stats?.malicious_count ?? 0
  const benign = stats?.benign_count ?? 0
  const pending = (stats?.pending_count ?? 0) + (stats?.processing_count ?? 0)
  const grantedGuess = quota + totalUploads
  const quotaPct = grantedGuess > 0 ? Math.round((quota / grantedGuess) * 100) : 0
  const isGoogle = user?.auth_provider && user.auth_provider !== 'local'

  const statCards = [
    { key: 'total', label: 'Total Detections', value: totalUploads, icon: <FileSearchOutlined />, tone: 'blue' },
    { key: 'mal', label: 'Malicious Found', value: malicious, icon: <WarningOutlined />, tone: 'red' },
    { key: 'ben', label: 'Benign', value: benign, icon: <CheckCircleOutlined />, tone: 'green' },
    { key: 'prog', label: 'In Progress', value: pending, icon: <SyncOutlined />, tone: 'amber' },
  ]

  const getFlagTag = (flag, status) => {
    const f = status === 'completed' ? flag : status
    if (f === 'malicious') return <Tag color="red" icon={<WarningOutlined />}>Malicious</Tag>
    if (f === 'benign') return <Tag color="green" icon={<SafetyCertificateOutlined />}>Benign</Tag>
    if (f === 'error') return <Tag>Error</Tag>
    return <Tag color="processing" icon={<SyncOutlined spin />}>Processing</Tag>
  }

  const columns = [
    {
      title: 'Package',
      key: 'pkg',
      width: '34%',
      ellipsis: true,
      render: (_, r) => (
        <div className="acct-pkg-cell">
          <Text strong ellipsis>{r.package_name || r.original_filename || '—'}</Text>
          {r.package_version ? <Text type="secondary" className="acct-pkg-ver"> @{r.package_version}</Text> : null}
        </div>
      ),
    },
    {
      title: 'Ecosystem', dataIndex: 'package_manager', key: 'pm', width: '12%',
      render: (pm) => <Tag color="blue">{(pm || 'pypi').toUpperCase()}</Tag>,
    },
    {
      title: 'Result', dataIndex: 'detection_flag', key: 'flag', width: '16%',
      render: (flag, r) => getFlagTag(flag, r.status),
    },
    {
      title: 'Risk', dataIndex: 'risk_score', key: 'risk', width: '9%', align: 'center',
      render: (v) => <span className={`risk-pill ${v >= 50 ? 'risk-high' : 'risk-low'}`}>{v ?? 0}</span>,
    },
    {
      title: 'Time', dataIndex: 'uploaded_at', key: 'time', width: '21%',
      render: (v) => (
        <Text type="secondary" className="acct-time-cell">
          <ClockCircleOutlined /> {fmtDate(v)}
        </Text>
      ),
    },
    {
      title: '', key: 'action', width: '8%', align: 'right',
      render: (_, r) => (
        <Button type="link" size="small" onClick={() => navigate(`/userdetect/${r.upload_id}`)}>
          View <RightOutlined />
        </Button>
      ),
    },
  ]

  return (
    <div className="account-page">
      <div className="account-content">

        {/* ===== Hero (own div — guaranteed dark bg, white text always legible) ===== */}
        <div className="acct-hero">
          <div className="acct-hero-glow" aria-hidden />
          <div className="acct-hero-grid" aria-hidden />
          <div className="acct-hero-body">
            <div className="acct-avatar-ring">
              <UserAvatar user={user} size={84} style={{ fontSize: 34 }} />
            </div>
            <div className="acct-hero-info">
              <div className="acct-hero-name">
                <span>{user?.full_name || user?.email?.split('@')[0]}</span>
                {user?.role === 'admin' && (
                  <span className="acct-role-chip"><CrownOutlined /> ADMIN</span>
                )}
              </div>
              <div className="acct-hero-email">{user?.email}</div>
              <div className="acct-hero-meta">
                <span className="acct-meta-chip">
                  {isGoogle ? <GoogleOutlined /> : null} {isGoogle ? user.auth_provider : 'local'} account
                </span>
                <span className="acct-meta-chip">Member since {fmtDay(user?.created_at)}</span>
                {user?.last_login && (
                  <span className="acct-meta-chip">Last seen {fmtDay(user.last_login)}</span>
                )}
              </div>
            </div>
            <div className="acct-hero-actions">
              <Button type="primary" size="large" icon={<CloudUploadOutlined />} onClick={() => navigate('/userdetect')}>
                New Detection
              </Button>
              {user?.role === 'admin' && (
                <Button size="large" ghost className="acct-ghost-btn" icon={<AppstoreOutlined />} onClick={() => navigate('/admin/users')}>
                  Admin Console
                </Button>
              )}
            </div>
          </div>
        </div>

        {/* ===== Quota panels ===== */}
        <Row gutter={[20, 20]} align="stretch" className="acct-section">
          <Col xs={24} md={12}>
            <div className="acct-panel acct-panel-quota">
              <div className="acct-panel-head">
                <span className="acct-panel-icon icon-violet"><ThunderboltOutlined /></span>
                <div>
                  <div className="acct-panel-title">Detection Quota</div>
                  <div className="acct-panel-sub">Shared by PyGuard &amp; SkillGuard</div>
                </div>
              </div>
              <div className="acct-quota-figure">
                <span className="acct-quota-num">{quota}</span>
                <span className="acct-quota-unit">cases left</span>
              </div>
              <Progress percent={quotaPct} showInfo={false} strokeColor={{ '0%': '#3D7BFD', '100%': '#7C3AED' }} trailColor="#eef1f7" />
              <div className="acct-panel-foot">
                Used <b>{totalUploads}</b> · <b>{quota}</b> remaining. Need more? Ask an administrator to top up.
              </div>
            </div>
          </Col>
          <Col xs={24} md={12}>
            <div className="acct-panel acct-panel-view">
              <div className="acct-panel-head">
                <span className="acct-panel-icon icon-blue"><DatabaseOutlined /></span>
                <div>
                  <div className="acct-panel-title">Intelligence View Limit</div>
                  <div className="acct-panel-sub">IntelliRadar threat rows</div>
                </div>
              </div>
              <div className="acct-quota-figure">
                <span className="acct-quota-num acct-num-blue">{viewLimit.toLocaleString()}</span>
                <span className="acct-quota-unit">rows</span>
              </div>
              <div className="acct-panel-foot">
                Maximum threat-intelligence rows you can browse. PyGuard / SkillGuard databases are open to all users.
              </div>
            </div>
          </Col>
        </Row>

        {/* ===== Stat tiles ===== */}
        <Row gutter={[20, 20]} align="stretch" className="acct-section">
          {statCards.map((c) => (
            <Col xs={12} md={6} key={c.key}>
              <div className="acct-stat">
                <span className={`acct-stat-icon tone-${c.tone}`}>{c.icon}</span>
                <div className="acct-stat-value">{c.value}</div>
                <div className="acct-stat-label">{c.label}</div>
              </div>
            </Col>
          ))}
        </Row>

        {/* ===== Recent detections (view-only) ===== */}
        <div className="acct-panel acct-history">
          <div className="acct-history-head">
            <div className="acct-panel-title"><ClockCircleOutlined /> Recent Detections</div>
            <Link to="/userdetect" className="acct-viewall">View all <RightOutlined /></Link>
          </div>
          {loading ? (
            <div className="account-center"><Spin /></div>
          ) : uploads.length === 0 ? (
            <Empty description="No detections yet" style={{ padding: '24px 0' }}>
              <Button type="primary" icon={<CloudUploadOutlined />} onClick={() => navigate('/userdetect')}>
                Run your first detection
              </Button>
            </Empty>
          ) : (
            <Table
              rowKey="upload_id"
              columns={columns}
              dataSource={uploads}
              pagination={false}
              size="middle"
              tableLayout="fixed"
              className="acct-table"
            />
          )}
        </div>

      </div>
    </div>
  )
}

export default Account
