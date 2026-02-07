import React, { useState, useEffect, useCallback, useRef } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { Input, Select, Button, Space, message, Card, Tag, Spin } from 'antd'
import { ArrowLeftOutlined, SaveOutlined, SendOutlined, PictureOutlined } from '@ant-design/icons'
import MDEditor, { commands } from '@uiw/react-md-editor'
import { useAuth } from '../context/AuthContext.jsx'
import {
  createArticle,
  updateArticle,
  getAdminArticle,
  uploadArticleImage,
} from '../services/articleApi'
import './ArticleEditor.css'

const { Option } = Select

const CATEGORIES = [
  { value: 'threat-analysis', label: 'Threat Analysis' },
  { value: 'ai-security', label: 'AI Security' },
  { value: 'research', label: 'Research' },
  { value: 'release', label: 'Release Notes' },
  { value: 'tutorial', label: 'Tutorial' },
]

const ArticleEditor = () => {
  const { id } = useParams()
  const navigate = useNavigate()
  const { isAuthenticated, user, loading: authLoading } = useAuth()
  const isEdit = Boolean(id)

  const [title, setTitle] = useState('')
  const [content, setContent] = useState('')
  const [excerpt, setExcerpt] = useState('')
  const [coverImage, setCoverImage] = useState('')
  const [category, setCategory] = useState('research')
  const [tagsInput, setTagsInput] = useState('')
  const [articleStatus, setArticleStatus] = useState('draft')
  const [saving, setSaving] = useState(false)
  const [loadingArticle, setLoadingArticle] = useState(false)

  useEffect(() => {
    if (!authLoading && (!isAuthenticated || user?.role !== 'admin')) {
      message.error('Admin access required')
      navigate('/login')
    }
  }, [isAuthenticated, user, authLoading])

  // Load existing article for editing
  useEffect(() => {
    if (isEdit && isAuthenticated && user?.role === 'admin') {
      setLoadingArticle(true)
      getAdminArticle(id)
        .then((data) => {
          setTitle(data.title || '')
          setContent(data.content || '')
          setExcerpt(data.excerpt || '')
          setCoverImage(data.cover_image || '')
          setCategory(data.category || 'research')
          setTagsInput((data.tags || []).join(', '))
          setArticleStatus(data.status || 'draft')
        })
        .catch(() => {
          message.error('Failed to load article')
          navigate('/admin/articles')
        })
        .finally(() => setLoadingArticle(false))
    }
  }, [id, isAuthenticated, user])

  const imageInputRef = useRef(null)

  // Upload a file and return the URL
  const handleImageUpload = useCallback(async (file) => {
    try {
      message.loading({ content: 'Uploading image...', key: 'img-upload' })
      const data = await uploadArticleImage(file)
      message.success({ content: 'Image uploaded', key: 'img-upload' })
      return data.url
    } catch (err) {
      message.error({ content: 'Image upload failed', key: 'img-upload' })
      return undefined
    }
  }, [])

  // Custom toolbar command: click to pick & upload image
  const imageUploadCommand = {
    name: 'upload-image',
    keyCommand: 'upload-image',
    buttonProps: { 'aria-label': 'Upload image', title: 'Upload image' },
    icon: (
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
        <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
        <circle cx="8.5" cy="8.5" r="1.5"/>
        <polyline points="21 15 16 10 5 21"/>
      </svg>
    ),
    execute: (state, api) => {
      // Stash the api so the file-input onChange can use it
      imageInputRef.current._mdApi = api
      imageInputRef.current.click()
    },
  }

  // Hidden file-input handler (triggered by toolbar button)
  const onImageInputChange = useCallback(async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    const url = await handleImageUpload(file)
    if (url) {
      const api = imageInputRef.current._mdApi
      if (api) {
        api.replaceSelection(`![${file.name}](${url})`)
      } else {
        setContent((prev) => prev + `\n![${file.name}](${url})\n`)
      }
    }
    // Reset so same file can be chosen again
    e.target.value = ''
  }, [handleImageUpload])

  // Paste handler: intercept image paste inside editor
  const onEditorPaste = useCallback(async (e) => {
    const items = e.clipboardData?.items
    if (!items) return

    for (let i = 0; i < items.length; i++) {
      if (items[i].type.startsWith('image/')) {
        e.preventDefault()
        const file = items[i].getAsFile()
        if (!file) break
        const url = await handleImageUpload(file)
        if (url) {
          // Get the textarea and insert at cursor
          const textarea = e.target
          if (textarea && textarea.setRangeText) {
            const insertText = `![image](${url})`
            const start = textarea.selectionStart
            textarea.setRangeText(insertText, start, textarea.selectionEnd, 'end')
            // Trigger React's onChange
            const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
              HTMLTextAreaElement.prototype, 'value'
            ).set
            nativeInputValueSetter.call(textarea, textarea.value)
            textarea.dispatchEvent(new Event('input', { bubbles: true }))
          } else {
            setContent((prev) => prev + `\n![image](${url})\n`)
          }
        }
        break
      }
    }
  }, [handleImageUpload])

  // Drop handler: intercept image drop inside editor
  const onEditorDrop = useCallback(async (e) => {
    const files = e.dataTransfer?.files
    if (!files || files.length === 0) return
    const file = files[0]
    if (!file.type.startsWith('image/')) return

    e.preventDefault()
    const url = await handleImageUpload(file)
    if (url) {
      const textarea = e.target
      if (textarea && textarea.setRangeText) {
        const insertText = `\n![${file.name}](${url})\n`
        const start = textarea.selectionStart
        textarea.setRangeText(insertText, start, textarea.selectionEnd, 'end')
        const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
          HTMLTextAreaElement.prototype, 'value'
        ).set
        nativeInputValueSetter.call(textarea, textarea.value)
        textarea.dispatchEvent(new Event('input', { bubbles: true }))
      } else {
        setContent((prev) => prev + `\n![${file.name}](${url})\n`)
      }
    }
  }, [handleImageUpload])

  const handleSave = async (publishNow = false) => {
    if (!title.trim()) {
      message.warning('Title is required')
      return
    }

    setSaving(true)
    const tags = tagsInput
      .split(',')
      .map(t => t.trim())
      .filter(Boolean)

    const payload = {
      title: title.trim(),
      content,
      excerpt: excerpt.trim(),
      cover_image: coverImage.trim(),
      category,
      tags,
      status: publishNow ? 'published' : articleStatus,
    }

    try {
      if (isEdit) {
        await updateArticle(id, payload)
        message.success('Article updated')
      } else {
        const result = await createArticle(payload)
        message.success('Article created')
        navigate(`/admin/articles/edit/${result.id}`)
        return
      }
    } catch (err) {
      message.error('Failed to save article')
    } finally {
      setSaving(false)
    }
  }

  const handleCoverUpload = useCallback(async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    try {
      const data = await uploadArticleImage(file)
      setCoverImage(data.url)
      message.success('Cover image uploaded')
    } catch {
      message.error('Cover upload failed')
    }
  }, [])

  if (authLoading || loadingArticle) {
    return (
      <div className="article-editor-loading">
        <Spin size="large" />
      </div>
    )
  }

  return (
    <div className="article-editor-page">
      <div className="article-editor-topbar">
        <Button
          type="text"
          icon={<ArrowLeftOutlined />}
          onClick={() => navigate('/admin/articles')}
        >
          Back
        </Button>
        <h3>{isEdit ? 'Edit Article' : 'New Article'}</h3>
        <Space>
          <Button
            icon={<SaveOutlined />}
            onClick={() => handleSave(false)}
            loading={saving}
          >
            Save Draft
          </Button>
          <Button
            type="primary"
            icon={<SendOutlined />}
            onClick={() => handleSave(true)}
            loading={saving}
          >
            Publish
          </Button>
        </Space>
      </div>

      <div className="article-editor-body">
        <div className="article-editor-main">
          <Input
            className="article-editor-title-input"
            placeholder="Article title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            size="large"
          />

          {/* Hidden file input for toolbar image upload */}
          <input
            ref={imageInputRef}
            type="file"
            accept="image/*"
            style={{ display: 'none' }}
            onChange={onImageInputChange}
          />
          <div className="article-editor-md" data-color-mode="light">
            <MDEditor
              value={content}
              onChange={setContent}
              height={600}
              preview="live"
              visibleDragbar={false}
              extraCommands={[
                imageUploadCommand,
                commands.divider,
                commands.codeEdit,
                commands.codeLive,
                commands.codePreview,
                commands.divider,
                commands.fullscreen,
              ]}
              textareaProps={{
                onPaste: onEditorPaste,
                onDrop: onEditorDrop,
              }}
            />
          </div>
        </div>

        <div className="article-editor-sidebar">
          <Card title="Settings" size="small">
            <div className="editor-field">
              <label>Status</label>
              <Select value={articleStatus} onChange={setArticleStatus} style={{ width: '100%' }}>
                <Option value="draft">
                  <Tag color="orange">Draft</Tag>
                </Option>
                <Option value="published">
                  <Tag color="green">Published</Tag>
                </Option>
              </Select>
            </div>

            <div className="editor-field">
              <label>Category</label>
              <Select value={category} onChange={setCategory} style={{ width: '100%' }}>
                {CATEGORIES.map(c => (
                  <Option key={c.value} value={c.value}>{c.label}</Option>
                ))}
              </Select>
            </div>

            <div className="editor-field">
              <label>Excerpt</label>
              <Input.TextArea
                value={excerpt}
                onChange={(e) => setExcerpt(e.target.value)}
                rows={3}
                placeholder="Short summary..."
                maxLength={500}
                showCount
              />
            </div>

            <div className="editor-field">
              <label>Tags (comma-separated)</label>
              <Input
                value={tagsInput}
                onChange={(e) => setTagsInput(e.target.value)}
                placeholder="security, malware, npm"
              />
            </div>

            <div className="editor-field">
              <label>Cover Image</label>
              {coverImage && (
                <div className="editor-cover-preview">
                  <img src={coverImage} alt="Cover" />
                </div>
              )}
              <input
                type="file"
                accept="image/*"
                onChange={handleCoverUpload}
              />
              <Input
                value={coverImage}
                onChange={(e) => setCoverImage(e.target.value)}
                placeholder="or paste URL"
                style={{ marginTop: 8 }}
                size="small"
              />
            </div>
          </Card>
        </div>
      </div>
    </div>
  )
}

export default ArticleEditor
