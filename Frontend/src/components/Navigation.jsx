import React, { useState, useEffect } from 'react'
import { Layout, Button, Dropdown, Space } from 'antd'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import {
  UserOutlined,
  LogoutOutlined,
  LoginOutlined,
  DownOutlined,
  DatabaseOutlined,
  BugOutlined,
  CloudUploadOutlined,
  RocketOutlined,
  BarChartOutlined,
  TeamOutlined,
  MenuOutlined,
  CloseOutlined,
  ThunderboltOutlined,
  FileTextOutlined,
  BranchesOutlined,
  SafetyOutlined
} from '@ant-design/icons'
import { useAuth } from '../context/AuthContext.jsx'
import UserAvatar from './UserAvatar.jsx'
import './Navigation.css'

const { Header } = Layout

const Navigation = () => {
  const location = useLocation()
  const navigate = useNavigate()
  const { isAuthenticated, user, logout } = useAuth()
  const [scrolled, setScrolled] = useState(false)
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)

  // Handle scroll effect
  useEffect(() => {
    const handleScroll = () => {
      setScrolled(window.scrollY > 20)
    }
    window.addEventListener('scroll', handleScroll)
    return () => window.removeEventListener('scroll', handleScroll)
  }, [])

  // Close mobile menu on navigation
  useEffect(() => {
    setMobileMenuOpen(false)
  }, [location.pathname])

  const isActive = (path) => location.pathname === path

  // User dropdown items
  const userMenuItems = [
    {
      key: 'profile',
      label: (
        <Link to="/account" className="user-profile-info">
          <div className="user-name">{user?.full_name || 'Signed in user'}</div>
          <div className="user-email">{user?.email}</div>
        </Link>
      ),
    },
    { type: 'divider' },
    {
      key: 'account',
      icon: <UserOutlined />,
      label: <Link to="/account">My Account</Link>,
    },
    {
      key: 'logout',
      icon: <LogoutOutlined />,
      label: 'Log out',
      onClick: () => {
        logout()
        navigate('/')
      },
    },
  ]

  // Add admin links if admin user
  if (user?.role === 'admin') {
    userMenuItems.splice(1, 0, {
      key: 'admin',
      label: <Link to="/admin">Admin Panel</Link>,
    }, {
      key: 'users',
      label: <Link to="/admin/users">User Management</Link>,
    }, {
      key: 'articles',
      label: <Link to="/admin/articles">Article Manager</Link>,
    }, {
      key: 'config',
      label: <Link to="/admin/config">Platform Config</Link>,
    })
  }

  return (
    <Header className={`nav-header ${scrolled ? 'nav-scrolled' : ''}`}>
      <div className="nav-container">
        {/* Logo */}
        <Link to="/" className="nav-logo">
          <img src="/maliverse_logo.svg" alt="MaliVerse" className="nav-logo-icon" />
          <span className="nav-logo-text">MaliVerse</span>
        </Link>

        {/* Desktop Navigation - Direct links without dropdown */}
        <nav className="nav-menu">
          <Link
            to="/database"
            className={`nav-link ${isActive('/database') ? 'active' : ''}`}
          >
            <DatabaseOutlined className="nav-link-icon" />
            IntelliRadar
          </Link>

          <Link
            to="/vulnerabilities"
            className={`nav-link ${isActive('/vulnerabilities') ? 'active' : ''}`}
          >
            <SafetyOutlined className="nav-link-icon" />
            Vulnerabilities
          </Link>

          <Link
            to="/pyguard"
            className={`nav-link ${isActive('/pyguard') ? 'active' : ''}`}
          >
            <BugOutlined className="nav-link-icon" />
            PkgGuard
          </Link>

          <Link
            to="/skillguard"
            className={`nav-link ${isActive('/skillguard') ? 'active' : ''}`}
          >
            <ThunderboltOutlined className="nav-link-icon" />
            SkillGuard
          </Link>

          <Link
            to="/clawhub"
            className={`nav-link ${isActive('/clawhub') ? 'active' : ''}`}
          >
            <BranchesOutlined className="nav-link-icon" />
            ClawHub
          </Link>

          <Link
            to="/pipeline-monitor"
            className={`nav-link ${isActive('/pipeline-monitor') ? 'active' : ''}`}
          >
            <RocketOutlined className="nav-link-icon" />
            Pipeline
          </Link>

          <Link
            to="/userdetect"
            className={`nav-link ${isActive('/userdetect') ? 'active' : ''}`}
          >
            <CloudUploadOutlined className="nav-link-icon" />
            Detection
          </Link>

          <Link
            to="/statistics"
            className={`nav-link ${isActive('/statistics') ? 'active' : ''}`}
          >
            <BarChartOutlined className="nav-link-icon" />
            Statistics
          </Link>

          <Link
            to="/reports"
            className={`nav-link ${isActive('/reports') ? 'active' : ''}`}
          >
            <FileTextOutlined className="nav-link-icon" />
            Reports
          </Link>

          <Link
            to="/about"
            className={`nav-link ${isActive('/about') ? 'active' : ''}`}
          >
            <TeamOutlined className="nav-link-icon" />
            Research
          </Link>
        </nav>

        {/* Auth Section */}
        <div className="nav-auth">
          {isAuthenticated ? (
            <Dropdown
              menu={{ items: userMenuItems }}
              placement="bottomRight"
              overlayClassName="nav-user-dropdown"
            >
              <button className="nav-user-btn">
                <UserAvatar user={user} size={32} className="nav-user-avatar-img" />
                <span className="nav-user-name">{user?.email?.split('@')[0] || 'Account'}</span>
                <DownOutlined className="nav-user-arrow" />
              </button>
            </Dropdown>
          ) : (
            <Space size={12}>
              <Button
                className="nav-signin-btn"
                onClick={() => navigate('/login')}
              >
                Sign in
              </Button>
              <Button
                type="primary"
                className="nav-register-btn"
                onClick={() => navigate('/register')}
              >
                Get Started
              </Button>
            </Space>
          )}
        </div>

        {/* Mobile Menu Toggle */}
        <button
          className="nav-mobile-toggle"
          onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
        >
          {mobileMenuOpen ? <CloseOutlined /> : <MenuOutlined />}
        </button>
      </div>

      {/* Mobile Menu */}
      <div className={`nav-mobile-menu ${mobileMenuOpen ? 'open' : ''}`}>
        <div className="nav-mobile-section">
          <div className="nav-mobile-label">Products</div>
          <Link to="/database" className="nav-mobile-link">
            <DatabaseOutlined /> IntelliRadar
          </Link>
          <Link to="/pyguard" className="nav-mobile-link">
            <BugOutlined /> PkgGuard
          </Link>
          <Link to="/skillguard" className="nav-mobile-link">
            <ThunderboltOutlined /> SkillGuard
          </Link>
          <Link to="/clawhub" className="nav-mobile-link">
            <BranchesOutlined /> ClawHub
          </Link>
          <Link to="/pipeline-monitor" className="nav-mobile-link">
            <RocketOutlined /> Pipeline Monitor
          </Link>
          <Link to="/userdetect" className="nav-mobile-link">
            <CloudUploadOutlined /> User Detection
          </Link>
        </div>

        <div className="nav-mobile-section">
          <Link to="/statistics" className="nav-mobile-link">
            <BarChartOutlined /> Statistics
          </Link>
          <Link to="/reports" className="nav-mobile-link">
            <FileTextOutlined /> Reports
          </Link>
          <Link to="/about" className="nav-mobile-link">
            <TeamOutlined /> Research
          </Link>
        </div>

        <div className="nav-mobile-auth">
          {isAuthenticated ? (
            <>
              <Link to="/account" className="nav-mobile-link">
                <UserOutlined /> My Account
              </Link>
              <div className="nav-mobile-user">{user?.email}</div>
              <Button
                block
                onClick={() => {
                  logout()
                  navigate('/')
                  setMobileMenuOpen(false)
                }}
              >
                Log out
              </Button>
            </>
          ) : (
            <>
              <Button
                block
                onClick={() => navigate('/login')}
                style={{ marginBottom: 8 }}
              >
                Sign in
              </Button>
              <Button
                type="primary"
                block
                onClick={() => navigate('/register')}
              >
                Get Started
              </Button>
            </>
          )}
        </div>
      </div>
    </Header>
  )
}

export default Navigation
