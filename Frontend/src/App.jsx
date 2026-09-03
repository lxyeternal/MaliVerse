import React from 'react'
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from 'react-query'
import { Layout } from 'antd'
import Navigation from './components/Navigation'
import Footer from './components/Footer'
import ScrollToTop from './components/ScrollToTop'
import ErrorBoundary from './components/ErrorBoundary'
import HomePage from './pages/HomePage'
import ThreatDatabase from './pages/ThreatDatabase'
import Vulnerabilities from './pages/Vulnerabilities'
import ThreatDetail from './pages/ThreatDetail'
import Search from './pages/Search'
import Statistics from './pages/Statistics'
import PipelineMonitor from './pages/PipelineMonitor'
import PyGuardDatabase from './pages/PyGuardDatabase'
import PyGuardDetail from './pages/PyGuardDetail'
import SkillGuardDatabase from './pages/SkillGuardDatabase'
import SkillGuardDetail from './pages/SkillGuardDetail'
import UserUpload from './pages/UserUpload'
import UserUploadDetail from './pages/UserUploadDetail'
import AdminVerify from './pages/AdminVerify'
import AuthPage from './pages/Auth'
import About from './pages/About'
import Reports from './pages/Reports'
import ReportDetail from './pages/ReportDetail'
import ArticleManager from './pages/ArticleManager'
import ArticleEditor from './pages/ArticleEditor'
import UserManagement from './pages/UserManagement'
import ConfigManagement from './pages/ConfigManagement'
import Account from './pages/Account'
import ClawHubAnalysis from './pages/ClawHubAnalysis'
import NotFound from './pages/NotFound'
import './App.css'

const { Content } = Layout

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
      staleTime: 5 * 60 * 1000,
    },
  },
})

function App() {
  return (
    <ErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <div className="App">
          <Router>
          <ScrollToTop />
          <Layout className="app-layout">
            <Navigation />
            <Content className="app-content">
              <Routes>
                <Route path="/" element={<HomePage />} />
                <Route path="/database" element={<ThreatDatabase />} />
                <Route path="/vulnerabilities" element={<Vulnerabilities />} />
                <Route path="/search" element={<Search />} />
                <Route path="/statistics" element={<Statistics />} />
                <Route path="/pipeline-monitor" element={<PipelineMonitor />} />
                <Route path="/threats/:id" element={<ThreatDetail />} />
                <Route path="/pyguard" element={<PyGuardDatabase />} />
                <Route path="/pyguard/:packageName/:version" element={<PyGuardDetail />} />
                <Route path="/skillguard" element={<SkillGuardDatabase />} />
                <Route path="/skillguard/:sgId" element={<SkillGuardDetail />} />
                <Route path="/clawhub" element={<ClawHubAnalysis />} />
                <Route path="/userdetect" element={<UserUpload />} />
                <Route path="/userdetect/:uploadId" element={<UserUploadDetail />} />
                <Route path="/account" element={<Account />} />
                <Route path="/reports" element={<Reports />} />
                <Route path="/reports/:slug" element={<ReportDetail />} />
                <Route path="/admin" element={<AdminVerify />} />
                <Route path="/admin/users" element={<UserManagement />} />
                <Route path="/admin/config" element={<ConfigManagement />} />
                <Route path="/admin/articles" element={<ArticleManager />} />
                <Route path="/admin/articles/new" element={<ArticleEditor />} />
                <Route path="/admin/articles/edit/:id" element={<ArticleEditor />} />
                <Route path="/about" element={<About />} />
                <Route path="/login" element={<AuthPage />} />
                <Route path="/register" element={<AuthPage />} />
                <Route path="*" element={<NotFound />} />
              </Routes>
            </Content>
            <Footer />
          </Layout>
        </Router>
        </div>
      </QueryClientProvider>
    </ErrorBoundary>
  )
}

export default App
