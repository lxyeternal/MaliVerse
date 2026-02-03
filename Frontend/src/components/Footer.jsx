import React from 'react'
import { Link } from 'react-router-dom'
import {
  GithubOutlined,
  MailOutlined,
  GlobalOutlined,
  SafetyCertificateOutlined,
  TeamOutlined
} from '@ant-design/icons'
import './Footer.css'

const Footer = () => {
  return (
    <footer className="footer">
      <div className="footer-container">
        {/* Main Footer Content */}
        <div className="footer-content">
          {/* Brand Section */}
          <div className="footer-brand">
            <Link to="/" className="footer-logo">
              <img src="/maliverse_logo_light.svg" alt="MaliVerse" className="footer-logo-icon" />
              <span className="footer-logo-text">MaliVerse</span>
            </Link>
            <p className="footer-tagline">
              Knowledge-Driven Supply Chain Security Platform
            </p>
            <p className="footer-description">
              Protecting AI and software ecosystems with real-time threat intelligence
              and advanced malicious package detection.
            </p>
            <div className="footer-badges">
              <span className="footer-badge">
                <SafetyCertificateOutlined /> 23k+ Threats
              </span>
              <span className="footer-badge">
                <GlobalOutlined /> 24+ Sources
              </span>
            </div>
          </div>

          {/* Products */}
          <div className="footer-section">
            <h4 className="footer-section-title">Products</h4>
            <ul className="footer-links">
              <li>
                <Link to="/database">IntelliRadar</Link>
                <span className="footer-link-desc">Threat Intelligence</span>
              </li>
              <li>
                <Link to="/pyguard">PyGuard</Link>
                <span className="footer-link-desc">Detection Platform</span>
              </li>
              <li>
                <Link to="/skillguard">SkillGuard</Link>
                <span className="footer-link-desc">AI Skill Security</span>
              </li>
              <li>
                <Link to="/userdetect">User Detection</Link>
                <span className="footer-link-desc">Upload & Scan</span>
              </li>
              <li>
                <Link to="/pipeline-monitor">Pipeline Monitor</Link>
                <span className="footer-link-desc">Task Tracking</span>
              </li>
            </ul>
          </div>

          {/* Resources */}
          <div className="footer-section">
            <h4 className="footer-section-title">Resources</h4>
            <ul className="footer-links">
              <li>
                <Link to="/statistics">Statistics</Link>
              </li>
              <li>
                <Link to="/about">Research</Link>
              </li>
              <li>
                <a href="https://github.com/lxyeternal" target="_blank" rel="noopener noreferrer">
                  GitHub
                </a>
              </li>
            </ul>
          </div>

          {/* Contact */}
          <div className="footer-section">
            <h4 className="footer-section-title">Contact</h4>
            <div className="footer-contact">
              <div className="footer-contact-item">
                <TeamOutlined className="footer-contact-icon" />
                <div>
                  <span className="footer-contact-label">Organization</span>
                  <span className="footer-contact-value">MaliVerse Team</span>
                </div>
              </div>
              <div className="footer-contact-item">
                <MailOutlined className="footer-contact-icon" />
                <div>
                  <span className="footer-contact-label">Email</span>
                  <a href="mailto:maliverse.dev@gmail.com" className="footer-contact-value">
                    maliverse.dev@gmail.com
                  </a>
                </div>
              </div>
            </div>
            <div className="footer-social">
              <a
                href="https://github.com/lxyeternal"
                target="_blank"
                rel="noopener noreferrer"
                className="footer-social-link"
                aria-label="GitHub"
              >
                <GithubOutlined />
              </a>
            </div>
          </div>
        </div>

        {/* Bottom Bar */}
        <div className="footer-bottom">
          <div className="footer-bottom-content">
            <p className="footer-copyright">
              &copy; Copyright 2025, All Rights Reserved by MaliVerse Pte. Ltd.
            </p>
            <p className="footer-research">
              Powered by Honywen
            </p>
          </div>
        </div>
      </div>
    </footer>
  )
}

export default Footer
