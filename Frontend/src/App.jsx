import React, { Suspense, lazy } from 'react'
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from 'react-query'
import { Layout } from 'antd'
import Navigation from './components/Navigation'
import Footer from './components/Footer'
import ScrollToTop from './components/ScrollToTop'
import ErrorBoundary from './components/ErrorBoundary'
import './App.css'
const HomePage = lazy(() => import('./pages/HomePage'))
const ThreatDatabase = lazy(() => import('./pages/ThreatDatabase'))
const Vulnerabilities = lazy(() => import('./pages/Vulnerabilities'))
const ThreatDetail = lazy(() => import('./pages/ThreatDetail'))
const Search = lazy(() => import('./pages/Search'))
const Statistics = lazy(() => import('./pages/Statistics'))
const PipelineMonitor = lazy(() => import('./pages/PipelineMonitor'))
const PyGuardDatabase = lazy(() => import('./pages/PyGuardDatabase'))
const PyGuardDetail = lazy(() => import('./pages/PyGuardDetail'))
const SkillGuardDatabase = lazy(() => import('./pages/SkillGuardDatabase'))
const SkillGuardDetail = lazy(() => import('./pages/SkillGuardDetail'))
const UserUpload = lazy(() => import('./pages/UserUpload'))
const UserUploadDetail = lazy(() => import('./pages/UserUploadDetail'))
const AdminVerify = lazy(() => import('./pages/AdminVerify'))
const AuthPage = lazy(() => import('./pages/Auth'))
const About = lazy(() => import('./pages/About'))
const Reports = lazy(() => import('./pages/Reports'))
const ReportDetail = lazy(() => import('./pages/ReportDetail'))
const ArticleManager = lazy(() => import('./pages/ArticleManager'))
const ArticleEditor = lazy(() => import('./pages/ArticleEditor'))
const UserManagement = lazy(() => import('./pages/UserManagement'))
const ConfigManagement = lazy(() => import('./pages/ConfigManagement'))
const Account = lazy(() => import('./pages/Account'))
const ClawHubAnalysis = lazy(() => import('./pages/ClawHubAnalysis'))
const NotFound = lazy(() => import('./pages/NotFound'))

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
              <Suspense fallback={<div style={{ minHeight: '60vh' }} />}>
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
              </Suspense>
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
