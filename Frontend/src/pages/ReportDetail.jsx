import React, { useState, useEffect } from 'react'
import { useParams, useNavigate, Link } from 'react-router-dom'
import { Button, Tag, Spin, message } from 'antd'
import {
  ArrowLeftOutlined,
  CalendarOutlined,
  EyeOutlined,
  UserOutlined,
  FileTextOutlined
} from '@ant-design/icons'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import rehypeRaw from 'rehype-raw'
import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter'
import { oneDark } from 'react-syntax-highlighter/dist/esm/styles/prism'
import { getArticle, getArticles } from '../services/articleApi'
import './ReportDetail.css'

const CATEGORY_COLORS = {
  'threat-analysis': 'red',
  'ai-security': 'purple',
  'research': 'blue',
  'release': 'green',
  'tutorial': 'orange',
}

const CATEGORY_LABELS = {
  'threat-analysis': 'Threat Analysis',
  'ai-security': 'AI Security',
  'research': 'Research',
  'release': 'Release Notes',
  'tutorial': 'Tutorial',
}

const ReportDetail = () => {
  const { slug } = useParams()
  const navigate = useNavigate()
  const [article, setArticle] = useState(null)
  const [loading, setLoading] = useState(true)
  const [recommended, setRecommended] = useState([])

  useEffect(() => {
    const fetchData = async () => {
      setLoading(true)
      try {
        const data = await getArticle(slug)
        setArticle(data)
      } catch (err) {
        console.error('Failed to fetch article:', err)
        message.error('Article not found')
        navigate('/reports')
      } finally {
        setLoading(false)
      }
    }
    fetchData()
  }, [slug])

  useEffect(() => {
    if (!article) return
    const fetchRecommended = async () => {
      try {
        const data = await getArticles({ page: 1, page_size: 6 })
        const filtered = (data.articles || []).filter(a => a.slug !== slug)
        setRecommended(filtered.slice(0, 5))
      } catch {
        // silent fail for recommendations
      }
    }
    fetchRecommended()
  }, [article, slug])

  const formatDate = (dateStr) => {
    if (!dateStr) return ''
    const d = new Date(dateStr)
    return d.toLocaleDateString('en-US', {
      year: 'numeric', month: 'long', day: 'numeric'
    })
  }

  if (loading) {
    return (
      <div className="report-detail-loading">
        <Spin size="large" />
      </div>
    )
  }

  if (!article) return null

  return (
    <div className="report-detail-page">
      {/* Hero */}
      <div
        className="report-detail-hero"
        style={article.cover_image ? {
          backgroundImage: `linear-gradient(rgba(15, 23, 42, 0.82), rgba(15, 23, 42, 0.95)), url(${article.cover_image})`,
          backgroundSize: 'cover',
          backgroundPosition: 'center',
        } : undefined}
      >
        <div className="report-detail-hero-bg">
          <div className="report-detail-hero-grid" />
          <div className="report-detail-hero-orb report-detail-hero-orb-1" />
          <div className="report-detail-hero-orb report-detail-hero-orb-2" />
        </div>

        <div className="report-detail-hero-content">
          <Button
            type="text"
            icon={<ArrowLeftOutlined />}
            onClick={() => navigate('/reports')}
            className="report-detail-back"
          >
            Back to Reports
          </Button>

          <Tag
            color={CATEGORY_COLORS[article.category] || 'default'}
            className="report-detail-category"
          >
            {CATEGORY_LABELS[article.category] || article.category}
          </Tag>

          <h1 className="report-detail-title">{article.title}</h1>

          <div className="report-detail-meta">
            <span><UserOutlined /> {article.author_name}</span>
            <span><CalendarOutlined /> {formatDate(article.published_at)}</span>
            <span><EyeOutlined /> {article.view_count || 0} views</span>
          </div>

          {article.tags?.length > 0 && (
            <div className="report-detail-tags">
              {article.tags.map(tag => (
                <Tag key={tag} className="report-detail-tag">{tag}</Tag>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Content + Sidebar */}
      <div className="report-detail-content">
        <div className="report-detail-main">
          <div className="report-detail-article-card">
            <article className="report-detail-article">
              <ReactMarkdown
                remarkPlugins={[remarkGfm]}
                rehypePlugins={[rehypeRaw]}
                components={{
                  code({ node, inline, className, children, ...props }) {
                    const match = /language-(\w+)/.exec(className || '')
                    return !inline && match ? (
                      <SyntaxHighlighter
                        style={oneDark}
                        language={match[1]}
                        PreTag="div"
                        {...props}
                      >
                        {String(children).replace(/\n$/, '')}
                      </SyntaxHighlighter>
                    ) : (
                      <code className={className} {...props}>
                        {children}
                      </code>
                    )
                  },
                  img({ src, alt, ...props }) {
                    return (
                      <img
                        src={src}
                        alt={alt || ''}
                        loading="lazy"
                        style={{ maxWidth: '100%' }}
                        {...props}
                      />
                    )
                  },
                  a({ href, children, ...props }) {
                    return (
                      <a href={href} target="_blank" rel="noopener noreferrer" {...props}>
                        {children}
                      </a>
                    )
                  }
                }}
              >
                {article.content}
              </ReactMarkdown>
            </article>
          </div>
        </div>

        {/* Sidebar */}
        <aside className="report-detail-sidebar">
          <div className="sidebar-card">
            <h3 className="sidebar-title">Recommended</h3>
            {recommended.length === 0 ? (
              <p className="sidebar-empty">No other articles yet.</p>
            ) : (
              <div className="sidebar-list">
                {recommended.map(item => (
                  <Link
                    key={item.id}
                    to={`/reports/${item.slug}`}
                    className="sidebar-item"
                  >
                    <div className="sidebar-item-cover">
                      {item.cover_image ? (
                        <img src={item.cover_image} alt="" />
                      ) : (
                        <div className="sidebar-item-placeholder">
                          <FileTextOutlined />
                        </div>
                      )}
                    </div>
                    <div className="sidebar-item-info">
                      <span className="sidebar-item-title">{item.title}</span>
                      <span className="sidebar-item-meta">
                        <Tag
                          color={CATEGORY_COLORS[item.category] || 'default'}
                          className="sidebar-item-tag"
                        >
                          {CATEGORY_LABELS[item.category] || item.category}
                        </Tag>
                        <span className="sidebar-item-views">
                          <EyeOutlined /> {item.view_count || 0}
                        </span>
                      </span>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  )
}

export default ReportDetail
