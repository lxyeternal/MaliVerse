import React, { useState, useEffect } from 'react'
import { Input, Select, Tag, Pagination, Spin, Empty } from 'antd'
import { Link } from 'react-router-dom'
import {
  SearchOutlined,
  EyeOutlined,
  CalendarOutlined,
  FileTextOutlined,
  ArrowRightOutlined,
  ReadOutlined
} from '@ant-design/icons'
import { getArticles } from '../services/articleApi'
import './Reports.css'

const { Option } = Select

const CATEGORIES = [
  { value: '', label: 'All Categories' },
  { value: 'threat-analysis', label: 'Threat Analysis' },
  { value: 'ai-security', label: 'AI Security' },
  { value: 'research', label: 'Research' },
  { value: 'release', label: 'Release Notes' },
  { value: 'tutorial', label: 'Tutorial' },
]

const CATEGORY_COLORS = {
  'threat-analysis': 'red',
  'ai-security': 'purple',
  'research': 'blue',
  'release': 'green',
  'tutorial': 'orange',
}

const Reports = () => {
  const [articles, setArticles] = useState([])
  const [loading, setLoading] = useState(false)
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize] = useState(12)
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('')

  const fetchArticles = async () => {
    setLoading(true)
    try {
      const data = await getArticles({ page, page_size: pageSize, search, category })
      setArticles(data.articles || [])
      setTotal(data.total || 0)
    } catch (err) {
      console.error('Failed to fetch articles:', err)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchArticles()
  }, [page, category])

  const handleSearch = () => {
    setPage(1)
    fetchArticles()
  }

  const handleCategoryChange = (val) => {
    setCategory(val)
    setPage(1)
  }

  const formatDate = (dateStr) => {
    if (!dateStr) return ''
    const d = new Date(dateStr)
    return d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' })
  }

  const getCategoryLabel = (val) => {
    const cat = CATEGORIES.find(c => c.value === val)
    return cat ? cat.label : val
  }

  return (
    <div className="reports-page">
      {/* Hero Header */}
      <div className="reports-hero">
        <div className="reports-hero-bg">
          <div className="reports-hero-grid" />
          <div className="reports-hero-orb reports-hero-orb-1" />
          <div className="reports-hero-orb reports-hero-orb-2" />
        </div>
        <div className="reports-hero-content">
          <div className="reports-hero-badge">
            <ReadOutlined /> Security Intelligence
          </div>
          <h1>
            Reports & <span className="text-gradient">Articles</span>
          </h1>
          <p className="reports-hero-subtitle">
            In-depth security research, threat analysis reports, and platform updates from the MaliVerse team
          </p>
        </div>
      </div>

      {/* Content */}
      <div className="reports-content">
        {/* Filters Bar */}
        <div className="reports-filters">
          <Input
            className="reports-search"
            placeholder="Search articles..."
            prefix={<SearchOutlined />}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onPressEnter={handleSearch}
            allowClear
          />
          <Select
            className="reports-category-select"
            value={category}
            onChange={handleCategoryChange}
          >
            {CATEGORIES.map(c => (
              <Option key={c.value} value={c.value}>{c.label}</Option>
            ))}
          </Select>
          {total > 0 && (
            <span className="reports-filter-count">
              {total} article{total !== 1 ? 's' : ''}
            </span>
          )}
        </div>

        {/* Articles Grid */}
        {loading ? (
          <div className="reports-loading">
            <Spin size="large" />
          </div>
        ) : articles.length === 0 ? (
          <Empty
            description="No articles published yet"
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            className="reports-empty"
          />
        ) : (
          <>
            <div className="articles-grid">
              {articles.map((article) => (
                <Link
                  key={article.id}
                  to={`/reports/${article.slug}`}
                  className="article-card"
                >
                  <div className="article-card-cover">
                    {article.cover_image ? (
                      <img src={article.cover_image} alt={article.title} />
                    ) : (
                      <div className="article-card-cover-placeholder">
                        <FileTextOutlined />
                      </div>
                    )}
                    <Tag
                      color={CATEGORY_COLORS[article.category] || 'default'}
                      className="article-card-category"
                    >
                      {getCategoryLabel(article.category)}
                    </Tag>
                  </div>
                  <div className="article-card-body">
                    <h3 className="article-card-title">{article.title}</h3>
                    <p className="article-card-excerpt">
                      {article.excerpt || article.content?.substring(0, 140)}
                    </p>
                    <div className="article-card-footer">
                      <div className="article-card-meta">
                        <span className="article-card-date">
                          <CalendarOutlined /> {formatDate(article.published_at)}
                        </span>
                        <span className="article-card-views">
                          <EyeOutlined /> {article.view_count || 0}
                        </span>
                      </div>
                      <ArrowRightOutlined className="article-card-arrow" />
                    </div>
                  </div>
                </Link>
              ))}
            </div>

            {total > pageSize && (
              <div className="reports-pagination">
                <Pagination
                  current={page}
                  total={total}
                  pageSize={pageSize}
                  onChange={(p) => setPage(p)}
                  showSizeChanger={false}
                />
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}

export default Reports
