import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { Table, Button, Tag, Space, Popconfirm, message, Card } from 'antd'
import {
  PlusOutlined,
  EditOutlined,
  DeleteOutlined,
  EyeOutlined
} from '@ant-design/icons'
import { useAuth } from '../context/AuthContext.jsx'
import { getAdminArticles, deleteArticle } from '../services/articleApi'
import './ArticleManager.css'

const CATEGORY_COLORS = {
  'threat-analysis': 'red',
  'ai-security': 'purple',
  'research': 'blue',
  'release': 'green',
  'tutorial': 'orange',
}

const ArticleManager = () => {
  const navigate = useNavigate()
  const { isAuthenticated, user, loading: authLoading } = useAuth()
  const [articles, setArticles] = useState([])
  const [loading, setLoading] = useState(false)
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize] = useState(20)

  useEffect(() => {
    if (!authLoading && (!isAuthenticated || user?.role !== 'admin')) {
      message.error('Admin access required')
      navigate('/login')
    }
  }, [isAuthenticated, user, authLoading])

  const fetchArticles = async () => {
    setLoading(true)
    try {
      const data = await getAdminArticles({ page, page_size: pageSize })
      setArticles(data.articles || [])
      setTotal(data.total || 0)
    } catch (err) {
      message.error('Failed to load articles')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (isAuthenticated && user?.role === 'admin') {
      fetchArticles()
    }
  }, [page, isAuthenticated, user])

  const handleDelete = async (id) => {
    try {
      await deleteArticle(id)
      message.success('Article deleted')
      fetchArticles()
    } catch (err) {
      message.error('Failed to delete article')
    }
  }

  const formatDate = (dateStr) => {
    if (!dateStr) return '-'
    return new Date(dateStr).toLocaleDateString('en-US', {
      year: 'numeric', month: 'short', day: 'numeric'
    })
  }

  const columns = [
    {
      title: 'Title',
      dataIndex: 'title',
      key: 'title',
      ellipsis: true,
      render: (text, record) => (
        <a onClick={() => navigate(`/admin/articles/edit/${record.id}`)}>{text}</a>
      ),
    },
    {
      title: 'Status',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (status) => (
        <Tag color={status === 'published' ? 'green' : 'orange'}>
          {status === 'published' ? 'Published' : 'Draft'}
        </Tag>
      ),
    },
    {
      title: 'Category',
      dataIndex: 'category',
      key: 'category',
      width: 140,
      render: (cat) => (
        <Tag color={CATEGORY_COLORS[cat] || 'default'}>{cat}</Tag>
      ),
    },
    {
      title: 'Views',
      dataIndex: 'view_count',
      key: 'view_count',
      width: 80,
      render: (count) => count || 0,
    },
    {
      title: 'Created',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 130,
      render: formatDate,
    },
    {
      title: 'Actions',
      key: 'actions',
      width: 160,
      render: (_, record) => (
        <Space>
          {record.status === 'published' && (
            <Button
              size="small"
              icon={<EyeOutlined />}
              onClick={() => window.open(`/reports/${record.slug}`, '_blank')}
            />
          )}
          <Button
            size="small"
            icon={<EditOutlined />}
            onClick={() => navigate(`/admin/articles/edit/${record.id}`)}
          />
          <Popconfirm
            title="Delete this article?"
            onConfirm={() => handleDelete(record.id)}
            okText="Yes"
            cancelText="No"
          >
            <Button size="small" danger icon={<DeleteOutlined />} />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  if (authLoading) return null

  return (
    <div className="article-manager-page">
      <div className="article-manager-header">
        <h2>Article Manager</h2>
        <span className="article-manager-subtitle">
          Create and manage reports and articles
        </span>
      </div>

      <div className="article-manager-content">
        <Card>
          <div className="article-manager-toolbar">
            <Button
              type="primary"
              icon={<PlusOutlined />}
              onClick={() => navigate('/admin/articles/new')}
            >
              New Article
            </Button>
          </div>
          <Table
            columns={columns}
            dataSource={articles}
            rowKey="id"
            loading={loading}
            pagination={{
              current: page,
              total,
              pageSize,
              onChange: setPage,
              showSizeChanger: false,
            }}
          />
        </Card>
      </div>
    </div>
  )
}

export default ArticleManager
