import React, { useState, useEffect, useRef, useCallback } from 'react'
import { Form, Input, Button, Typography, Divider, message } from 'antd'
import { LockOutlined, MailOutlined, UserOutlined, ArrowLeftOutlined } from '@ant-design/icons'
import { useNavigate, useLocation } from 'react-router-dom'
import { useAuth } from '../context/AuthContext.jsx'
import './Auth.css'

const GOOGLE_CLIENT_ID = '683837468831-a4io4bac387h893a56kivdmt45rjahvc.apps.googleusercontent.com'

const { Title, Text } = Typography

const GoogleIcon = () => (
  <svg width="18" height="18" viewBox="0 0 18 18" fill="none">
    <path d="M17.64 9.2c0-.637-.057-1.251-.164-1.84H9v3.481h4.844a4.14 4.14 0 01-1.796 2.716v2.259h2.908c1.702-1.567 2.684-3.875 2.684-6.615z" fill="#4285F4"/>
    <path d="M9 18c2.43 0 4.467-.806 5.956-2.18l-2.908-2.259c-.806.54-1.837.86-3.048.86-2.344 0-4.328-1.584-5.036-3.711H.957v2.332A8.997 8.997 0 009 18z" fill="#34A853"/>
    <path d="M3.964 10.71A5.41 5.41 0 013.682 9c0-.593.102-1.17.282-1.71V4.958H.957A8.996 8.996 0 000 9c0 1.452.348 2.827.957 4.042l3.007-2.332z" fill="#FBBC05"/>
    <path d="M9 3.58c1.321 0 2.508.454 3.44 1.345l2.582-2.58C13.463.891 11.426 0 9 0A8.997 8.997 0 00.957 4.958L3.964 7.29C4.672 5.163 6.656 3.58 9 3.58z" fill="#EA4335"/>
  </svg>
)

const AuthPage = () => {
  const { login, register, googleLogin, isAuthenticated, user } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const initialMode = location.pathname === '/register' ? 'register' : 'login'
  const [mode, setMode] = useState(initialMode)
  const [submitting, setSubmitting] = useState(false)
  const [googleLoading, setGoogleLoading] = useState(false)
  const redirectPath = location.state?.from || '/database'
  const googleBtnRef = useRef(null)

  const handleGoogleCallback = useCallback(async (response) => {
    setGoogleLoading(true)
    try {
      await googleLogin(response.credential)
      navigate(redirectPath, { replace: true })
    } catch (error) {
      const detail = error?.body ? (() => {
        try { return JSON.parse(error.body)?.detail || error.message } catch (_) { return error.message }
      })() : error?.message
      message.error(detail || 'Google sign-in failed')
    } finally {
      setGoogleLoading(false)
    }
  }, [googleLogin, navigate, redirectPath])

  // Sync mode with URL when navigating from other pages
  useEffect(() => {
    const target = location.pathname === '/register' ? 'register' : 'login'
    setMode(target)
  }, [location.pathname])

  // Render real Google button as transparent overlay (user's physical click triggers it)
  useEffect(() => {
    if (isAuthenticated || !googleBtnRef.current) return
    const container = googleBtnRef.current

    const renderGoogleBtn = () => {
      if (!window.google?.accounts?.id) return false
      window.google.accounts.id.initialize({
        client_id: GOOGLE_CLIENT_ID,
        callback: handleGoogleCallback,
      })
      container.innerHTML = ''
      window.google.accounts.id.renderButton(container, {
        type: 'standard',
        theme: 'outline',
        size: 'large',
        width: 400,
        text: 'signin_with',
        shape: 'rectangular',
        logo_alignment: 'left',
      })
      return true
    }

    if (!renderGoogleBtn()) {
      const timer = setInterval(() => {
        if (renderGoogleBtn()) clearInterval(timer)
      }, 100)
      return () => clearInterval(timer)
    }
  }, [isAuthenticated, handleGoogleCallback, mode])

  const handleLogin = async (values) => {
    setSubmitting(true)
    try {
      await login({ email: values.email.trim().toLowerCase(), password: values.password })
      navigate(redirectPath, { replace: true })
    } catch (error) {
      const detail = error?.body ? (() => {
        try { return JSON.parse(error.body)?.detail || error.message } catch (_) { return error.message }
      })() : error?.message
      message.error(detail || 'Unable to sign in')
    } finally {
      setSubmitting(false)
    }
  }

  const handleRegister = async (values) => {
    setSubmitting(true)
    try {
      await register({
        email: values.email.trim().toLowerCase(),
        password: values.password,
        fullName: values.fullName || '',
      })
      setMode('login')
      message.success('Account created! You can now sign in.')
    } catch (error) {
      const detail = error?.body ? (() => {
        try { return JSON.parse(error.body)?.detail || error.message } catch (_) { return error.message }
      })() : error?.message
      message.error(detail || 'Registration failed')
    } finally {
      setSubmitting(false)
    }
  }

  // If already authenticated, redirect
  useEffect(() => {
    if (isAuthenticated && user) {
      navigate(redirectPath, { replace: true })
    }
  }, [isAuthenticated, user])

  return (
    <div className="auth-page">
      {/* Background decoration */}
      <div className="auth-bg">
        <div className="auth-bg-gradient" />
        <div className="auth-bg-grid" />
        <div className="auth-bg-orb auth-bg-orb-1" />
        <div className="auth-bg-orb auth-bg-orb-2" />
      </div>

      <div className="auth-container">
        {/* Left: Branding panel */}
        <div className="auth-branding">
          <div className="auth-branding-content">
            <div className="auth-brand-icon">
              <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                <path d="M9 12l2 2 4-4"/>
              </svg>
            </div>
            <Title level={2} className="auth-brand-title">MaliVerse</Title>
            <Text className="auth-brand-desc">
              Threat Intelligence Platform for Malicious Software Package Detection
            </Text>
            <div className="auth-brand-features">
              <div className="auth-feature">
                <span className="auth-feature-dot" />
                <span>Real-time malware detection across PyPI, NPM, Maven</span>
              </div>
              <div className="auth-feature">
                <span className="auth-feature-dot" />
                <span>AI-powered code analysis with multi-tool consensus</span>
              </div>
              <div className="auth-feature">
                <span className="auth-feature-dot" />
                <span>Claude Skills & MCP security scanning</span>
              </div>
            </div>
          </div>
        </div>

        {/* Right: Auth form */}
        <div className="auth-form-panel">
          <div className="auth-form-inner">
            {mode === 'login' ? (
              <>
                <div className="auth-form-header">
                  <Title level={3} className="auth-form-title">Welcome back</Title>
                  <Text className="auth-form-subtitle">Sign in to access threat intelligence</Text>
                </div>
                <div className="google-btn-wrapper">
                  <div className="auth-google-btn-visual" aria-hidden="true">
                    <GoogleIcon />
                    <span>{googleLoading ? 'Signing in...' : 'Continue with Google'}</span>
                  </div>
                  <div ref={googleBtnRef} className="google-btn-overlay" />
                </div>

                <Divider plain className="auth-divider">or</Divider>

                <Form layout="vertical" onFinish={handleLogin} className="auth-form">
                  <Form.Item
                    name="email"
                    rules={[
                      { required: true, message: 'Email is required' },
                      { type: 'email', message: 'Enter a valid email' },
                    ]}
                  >
                    <Input
                      prefix={<MailOutlined className="auth-input-icon" />}
                      placeholder="Email address"
                      size="large"
                      className="auth-input"
                    />
                  </Form.Item>
                  <Form.Item
                    name="password"
                    rules={[{ required: true, message: 'Password is required' }]}
                  >
                    <Input.Password
                      prefix={<LockOutlined className="auth-input-icon" />}
                      placeholder="Password"
                      size="large"
                      className="auth-input"
                    />
                  </Form.Item>
                  <Button
                    type="primary"
                    htmlType="submit"
                    size="large"
                    block
                    loading={submitting}
                    className="auth-submit-btn"
                  >
                    Sign In
                  </Button>
                </Form>

                <div className="auth-switch">
                  <Text className="auth-switch-text">Don't have an account?</Text>
                  <button type="button" className="auth-switch-btn" onClick={() => setMode('register')}>
                    Create account
                  </button>
                </div>
              </>
            ) : (
              <>
                <div className="auth-form-header">
                  <button type="button" className="auth-back-btn" onClick={() => setMode('login')}>
                    <ArrowLeftOutlined /> Back to sign in
                  </button>
                  <Title level={3} className="auth-form-title">Create account</Title>
                  <Text className="auth-form-subtitle">Get started with MaliVerse intelligence</Text>
                </div>

                <div className="google-btn-wrapper">
                  <div className="auth-google-btn-visual" aria-hidden="true">
                    <GoogleIcon />
                    <span>{googleLoading ? 'Signing up...' : 'Continue with Google'}</span>
                  </div>
                  <div ref={googleBtnRef} className="google-btn-overlay" />
                </div>

                <Divider plain className="auth-divider">or</Divider>

                <Form layout="vertical" onFinish={handleRegister} className="auth-form">
                  <Form.Item name="fullName">
                    <Input
                      prefix={<UserOutlined className="auth-input-icon" />}
                      placeholder="Full name (optional)"
                      size="large"
                      className="auth-input"
                    />
                  </Form.Item>
                  <Form.Item
                    name="email"
                    rules={[
                      { required: true, message: 'Email is required' },
                      { type: 'email', message: 'Enter a valid email' },
                    ]}
                  >
                    <Input
                      prefix={<MailOutlined className="auth-input-icon" />}
                      placeholder="Email address"
                      size="large"
                      className="auth-input"
                    />
                  </Form.Item>
                  <Form.Item
                    name="password"
                    rules={[
                      { required: true, message: 'Password is required' },
                      { min: 6, message: 'At least 6 characters' },
                    ]}
                  >
                    <Input.Password
                      prefix={<LockOutlined className="auth-input-icon" />}
                      placeholder="Password"
                      size="large"
                      className="auth-input"
                    />
                  </Form.Item>
                  <Form.Item
                    name="confirm"
                    dependencies={['password']}
                    rules={[
                      { required: true, message: 'Please confirm password' },
                      ({ getFieldValue }) => ({
                        validator(_, value) {
                          if (!value || getFieldValue('password') === value) return Promise.resolve()
                          return Promise.reject(new Error('Passwords do not match'))
                        },
                      }),
                    ]}
                  >
                    <Input.Password
                      prefix={<LockOutlined className="auth-input-icon" />}
                      placeholder="Confirm password"
                      size="large"
                      className="auth-input"
                    />
                  </Form.Item>
                  <Button
                    type="primary"
                    htmlType="submit"
                    size="large"
                    block
                    loading={submitting}
                    className="auth-submit-btn"
                  >
                    Create Account
                  </Button>
                </Form>

                <div className="auth-switch">
                  <Text className="auth-switch-text">Already have an account?</Text>
                  <button type="button" className="auth-switch-btn" onClick={() => setMode('login')}>
                    Sign in
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

export default AuthPage
