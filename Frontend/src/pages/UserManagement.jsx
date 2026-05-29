import React, { useState, useEffect, useCallback } from 'react'
import {
  Card, Typography, Table, Tag, Space, Row, Col, Statistic, Button, Input,
  Select, message, Modal, Form, InputNumber, Switch, Tooltip, Alert, Spin, Avatar
} from 'antd'
import {
  TeamOutlined, UserOutlined, CrownOutlined, SafetyOutlined,
  CloudUploadOutlined, DatabaseOutlined, BugOutlined, ThunderboltOutlined,
  ReloadOutlined, EditOutlined, SearchOutlined, GoogleOutlined,
  PlusOutlined, ClockCircleOutlined
} from '@ant-design/icons'
import { useAuth } from '../context/AuthContext.jsx'
import {
  getUsersOverview, listUsers, getUserDetail, updateUser, topupQuota
} from '../services/adminApi'
import './UserManagement.css'

const { Title, Text } = Typography
const { Option } = Select

const fmtDate = (v) => {
  if (!v) return '-'
  const d = new Date(v)
  return isNaN(d.getTime()) ? '-' : d.toLocaleString()
}

const UserManagement = () => {
  const { isAuthenticated, user, loading: authLoading } = useAuth()

  const [overview, setOverview] = useState(null)
  const [users, setUsers] = useState([])
  const [loading, setLoading] = useState(false)
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [search, setSearch] = useState('')
  const [roleFilter, setRoleFilter] = useState(null)
  const [activeFilter, setActiveFilter] = useState(null)

  // Edit modal
  const [editOpen, setEditOpen] = useState(false)
  const [editing, setEditing] = useState(null)
  const [saving, setSaving] = useState(false)
  const [form] = Form.useForm()
  const [history, setHistory] = useState([])

  const isAdmin = user?.role === 'admin'

  const fetchOverview = useCallback(async () => {
    try {
      setOverview(await getUsersOverview())
    } catch (e) {
      console.error(e)
    }
  }, [])

  const fetchUsers = useCallback(async () => {
    setLoading(true)
    try {
      const data = await listUsers({
        page, pageSize, search: search || undefined,
        role: roleFilter || undefined,
        isActive: activeFilter,
      })
      setUsers(data.users || [])
      setTotal(data.total || 0)
    } catch (e) {
      message.error(e.message || 'Failed to load users')
    } finally {
      setLoading(false)
    }
  }, [page, pageSize, search, roleFilter, activeFilter])

  useEffect(() => {
    if (isAdmin) { fetchOverview() }
  }, [isAdmin, fetchOverview])

  useEffect(() => {
    if (isAdmin) { fetchUsers() }
  }, [isAdmin, fetchUsers])

  const openEdit = async (record) => {
    setEditing(record)
    setHistory([])
    form.setFieldsValue({
      full_name: record.full_name,
      view_limit: record.view_limit,
      detection_quota: record.detection_quota,
      role: record.role || 'user',
      is_active: record.is_active !== false,
    })
    setEditOpen(true)
    try {
      const detail = await getUserDetail(record.id)
      setHistory(detail.login_history || [])
    } catch (e) { /* non-fatal */ }
  }

  const handleSave = async () => {
    try {
      const values = await form.validateFields()
      setSaving(true)
      const { user: updated } = await updateUser(editing.id, values)
      message.success('User updated')
      setEditOpen(false)
      // Refresh the row in place + overview
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? { ...u, ...updated } : u)))
      fetchOverview()
    } catch (e) {
      if (e?.errorFields) return // form validation
      message.error(e.message || 'Update failed')
    } finally {
      setSaving(false)
    }
  }

  const quickTopup = async (record, add) => {
    try {
      const { detection_quota } = await topupQuota(record.id, add)
      message.success(`${add > 0 ? 'Added' : 'Deducted'} ${Math.abs(add)} — quota now ${detection_quota}`)
      setUsers((prev) => prev.map((u) => (u.id === record.id ? { ...u, detection_quota } : u)))
      if (editing?.id === record.id) {
        form.setFieldsValue({ detection_quota })
      }
    } catch (e) {
      message.error(e.message || 'Top-up failed')
    }
  }

  // ---- Access guards ----
  if (authLoading) {
    return <div className="user-mgmt"><div className="um-center"><Spin size="large" /></div></div>
  }
  if (!isAuthenticated || !isAdmin) {
    return (
      <div className="user-mgmt">
        <div className="um-content">
          <Alert
            className="auth-required-card"
            type="error"
            showIcon
            message="Admin privileges required"
            description="You must be signed in as an administrator to access user management."
          />
        </div>
      </div>
    )
  }

  const ov = overview || {}
  const u = ov.users || {}
  const d = ov.detections || {}
  const ds = ov.datasets || {}

  const columns = [
    {
      title: 'User',
      key: 'user',
      width: 260,
      render: (_, r) => (
        <Space>
          <Avatar src={r.avatar_url} icon={<UserOutlined />} />
          <div>
            <div><Text strong>{r.full_name || r.email?.split('@')[0]}</Text></div>
            <div><Text type="secondary" style={{ fontSize: 12 }}>{r.email}</Text></div>
          </div>
        </Space>
      ),
    },
    {
      title: 'Role',
      dataIndex: 'role',
      key: 'role',
      width: 90,
      render: (role) => role === 'admin'
        ? <Tag color="gold" icon={<CrownOutlined />}>ADMIN</Tag>
        : <Tag>user</Tag>,
    },
    {
      title: 'Status',
      dataIndex: 'is_active',
      key: 'is_active',
      width: 90,
      render: (a) => a !== false
        ? <Tag color="green">active</Tag>
        : <Tag color="red">disabled</Tag>,
    },
    {
      title: 'Auth',
      dataIndex: 'auth_provider',
      key: 'auth_provider',
      width: 90,
      render: (p) => p && p !== 'local'
        ? <Tag color="blue" icon={<GoogleOutlined />}>{p}</Tag>
        : <Tag>local</Tag>,
    },
    {
      title: <Tooltip title="Max intelligence rows viewable">View limit</Tooltip>,
      dataIndex: 'view_limit',
      key: 'view_limit',
      width: 110,
      render: (v) => <Text>{v ?? 500}</Text>,
    },
    {
      title: <Tooltip title="Remaining detection cases (PyGuard + SkillGuard, shared)">Detection quota</Tooltip>,
      key: 'detection_quota',
      width: 200,
      render: (_, r) => (
        <Space>
          <Tag color={r.detection_quota > 0 ? 'geekblue' : 'red'}>{r.detection_quota ?? 0} left</Tag>
          <Tooltip title="+10">
            <Button size="small" icon={<PlusOutlined />} onClick={() => quickTopup(r, 10)} />
          </Tooltip>
          <Tooltip title="+50">
            <Button size="small" onClick={() => quickTopup(r, 50)}>50</Button>
          </Tooltip>
        </Space>
      ),
    },
    {
      title: <Tooltip title="Detection cases this user has run">Used</Tooltip>,
      key: 'used',
      width: 110,
      render: (_, r) => (
        <Tooltip title={`${r.detections_malicious || 0} malicious`}>
          <Tag color="purple">{r.detections_used || 0}</Tag>
        </Tooltip>
      ),
    },
    {
      title: 'Last login',
      dataIndex: 'last_login',
      key: 'last_login',
      width: 190,
      render: (v) => (
        <Text type="secondary" style={{ whiteSpace: 'nowrap' }}>
          <ClockCircleOutlined /> {fmtDate(v)}
        </Text>
      ),
    },
    {
      title: 'Actions',
      key: 'actions',
      width: 100,
      fixed: 'right',
      render: (_, r) => (
        <Button type="primary" ghost size="small" icon={<EditOutlined />} onClick={() => openEdit(r)}>
          Edit
        </Button>
      ),
    },
  ]

  return (
    <div className="user-mgmt">
      <div className="um-header">
        <div className="um-content">
          <Title level={2} style={{ color: '#fff', margin: 0 }}>
            <TeamOutlined /> User Management
          </Title>
          <Text style={{ color: 'rgba(255,255,255,0.85)' }}>
            Manage accounts, view usage, and set per-user quotas
          </Text>
        </div>
      </div>

      <div className="um-content">
        {/* Overview cards */}
        <Row gutter={[16, 16]} align="stretch" className="um-stats">
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="Total Users" value={u.total || 0} prefix={<TeamOutlined />} /></Card>
          </Col>
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="Admins" value={u.admins || 0} prefix={<CrownOutlined />} valueStyle={{ color: '#d48806' }} /></Card>
          </Col>
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="Active" value={u.active || 0} prefix={<SafetyOutlined />} valueStyle={{ color: '#52c41a' }} /></Card>
          </Col>
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="New (7d)" value={u.new_this_week || 0} prefix={<PlusOutlined />} /></Card>
          </Col>
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="Google linked" value={u.google_linked || 0} prefix={<GoogleOutlined />} /></Card>
          </Col>
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="User Detections" value={d.total_user_uploads || 0} prefix={<CloudUploadOutlined />} /></Card>
          </Col>
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="Intel Threats" value={ds.intelligence_threats || 0} prefix={<DatabaseOutlined />} /></Card>
          </Col>
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="PyGuard Pkgs" value={ds.pyguard_packages || 0} prefix={<BugOutlined />} /></Card>
          </Col>
          <Col xs={12} sm={8} md={6} lg={4}>
            <Card><Statistic title="SkillGuard Skills" value={ds.skillguard_skills || 0} prefix={<ThunderboltOutlined />} /></Card>
          </Col>
        </Row>

        {/* Filters */}
        <Card className="um-filter-card">
          <Space wrap>
            <Input
              allowClear
              placeholder="Search email / name"
              prefix={<SearchOutlined />}
              style={{ width: 260 }}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onPressEnter={() => { setPage(1); fetchUsers() }}
            />
            <Select allowClear placeholder="Role" style={{ width: 120 }} value={roleFilter}
              onChange={(v) => { setRoleFilter(v); setPage(1) }}>
              <Option value="admin">Admin</Option>
              <Option value="user">User</Option>
            </Select>
            <Select allowClear placeholder="Status" style={{ width: 130 }} value={activeFilter}
              onChange={(v) => { setActiveFilter(v); setPage(1) }}>
              <Option value="true">Active</Option>
              <Option value="false">Disabled</Option>
            </Select>
            <Button type="primary" icon={<SearchOutlined />} onClick={() => { setPage(1); fetchUsers() }}>Search</Button>
            <Button icon={<ReloadOutlined />} onClick={() => { fetchUsers(); fetchOverview() }}>Refresh</Button>
          </Space>
        </Card>

        {/* Users table */}
        <Card className="um-table-card" title={`Users (${total})`}>
          <Table
            rowKey="id"
            loading={loading}
            columns={columns}
            dataSource={users}
            scroll={{ x: 1240 }}
            pagination={{
              current: page,
              pageSize,
              total,
              showSizeChanger: true,
              showTotal: (t) => `Total ${t} users`,
              onChange: (p, ps) => { setPage(p); setPageSize(ps) },
            }}
          />
        </Card>
      </div>

      {/* Edit modal */}
      <Modal
        title={editing ? `Edit — ${editing.email}` : 'Edit user'}
        open={editOpen}
        onCancel={() => setEditOpen(false)}
        onOk={handleSave}
        confirmLoading={saving}
        okText="Save"
        width={560}
      >
        <Form form={form} layout="vertical">
          <Form.Item label="Full name" name="full_name">
            <Input placeholder="Display name" />
          </Form.Item>
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item
                label="View limit (intelligence rows)"
                name="view_limit"
                rules={[{ required: true, message: 'Required' }]}
              >
                <InputNumber min={0} max={100000} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                label="Detection quota (cases left)"
                name="detection_quota"
                rules={[{ required: true, message: 'Required' }]}
              >
                <InputNumber min={0} max={100000} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>
          <Space style={{ marginBottom: 16 }}>
            <Text type="secondary">Quick top-up:</Text>
            <Button size="small" onClick={() => quickTopup(editing, 10)}>+10</Button>
            <Button size="small" onClick={() => quickTopup(editing, 50)}>+50</Button>
            <Button size="small" onClick={() => quickTopup(editing, 100)}>+100</Button>
          </Space>
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item label="Role" name="role">
                <Select>
                  <Option value="user">User</Option>
                  <Option value="admin">Admin</Option>
                </Select>
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item label="Active" name="is_active" valuePropName="checked">
                <Switch checkedChildren="Active" unCheckedChildren="Disabled" />
              </Form.Item>
            </Col>
          </Row>

          {history.length > 0 && (
            <div className="um-history">
              <Text strong>Recent logins</Text>
              <ul>
                {history.slice(0, 5).map((h, i) => (
                  <li key={i}>
                    <ClockCircleOutlined /> {fmtDate(h.login_time)}
                    {h.ip_address ? <Text type="secondary"> · {h.ip_address}</Text> : null}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Form>
      </Modal>
    </div>
  )
}

export default UserManagement
