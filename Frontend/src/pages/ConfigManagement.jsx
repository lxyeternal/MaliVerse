import React, { useState, useEffect, useCallback } from 'react'
import {
  Card, Typography, Switch, InputNumber, Input, Select, Button, message,
  Spin, Alert, Space, Row, Col, Divider, Tag, Table, Statistic, Tabs,
  AutoComplete, Tooltip, Popconfirm
} from 'antd'
import {
  SettingOutlined, ClockCircleOutlined, ToolOutlined, RobotOutlined,
  LockOutlined, ReloadOutlined, SaveOutlined, DollarOutlined, ApiOutlined,
  CloudServerOutlined, ThunderboltOutlined, DatabaseOutlined, FileTextOutlined,
  DeleteOutlined, ClearOutlined
} from '@ant-design/icons'
import { useAuth } from '../context/AuthContext.jsx'
import {
  getAllConfig, updateConfigSection, updateSecret, getLlmUsage,
  getLogs, clearServiceLogs, runLogCleanup
} from '../services/adminApi'

const { Title, Text, Paragraph } = Typography
const { Option } = Select

const PROVIDERS = ['custom', 'openai', 'azure', 'ollama']
// Provider → human label (the "4 modes"). custom = the relay (中转站).
const PROVIDER_LABEL = {
  custom: 'Relay (中转站)', openai: 'OpenAI (official)', azure: 'Azure', ollama: 'Ollama'
}
const PROVIDER_COLOR = { custom: 'blue', openai: 'green', azure: 'geekblue', ollama: 'purple' }

// Platforms that can carry their own credentials (settings.secrets.providers.by_platform),
// so one platform exhausting a key's quota does not stop the others. Unset fields
// fall back to the shared credentials above.
const CREDENTIAL_PLATFORMS = [
  { key: 'intelliradar', label: 'IntelliRadar — threat intelligence' },
  { key: 'pkgguard', label: 'PkgGuard — pyguard package detection' },
  { key: 'skillguard', label: 'SkillGuard — skill monitoring' },
  { key: 'userdetect', label: 'UserDetect — user uploads' },
]

// Friendly labels for detection-tool groups (per-pipeline tool profiles).
const TOOL_GROUP_LABEL = {
  skillguard: 'SkillGuard — User detection (user-facing)',
  skillguard_clawhub: 'SkillGuard — ClawHub (incremental)',
  skillguard_skillsmp_inc: 'SkillGuard — SkillsMP (incremental)',
  skillguard_skillsmp_full: 'SkillGuard — SkillsMP (full scan)',
  pkgguard_pypi: 'PkgGuard — PyPI',
  pkgguard_npm: 'PkgGuard — npm',
}

// Models available on the relay — used for the model autocomplete (convenience only;
// you can still type any model name).
// gpt-5.4-pro is intentionally excluded: it only works via the Responses API
// (/v1/responses), not the Chat Completions API our clients use.
const MODEL_OPTIONS = [
  'gpt-5.5', 'gpt-5.4', 'gpt-5.4-mini',
  'claude-opus-4-8', 'claude-opus-4-7', 'claude-sonnet-4-6',
  'deepseek-v4-pro', 'deepseek-v4-flash',
  'text-embedding-3-large'
].map((v) => ({ value: v }))

// gpt-5.x / o1·o3·o4 are reasoning models: the backend auto-routes them through
// the reasoning request shape regardless of the toggle, so we show a locked "Auto"
// badge instead of a switch (reflects reality; the toggle would be a no-op).
const isAutoReasoning = (model) => {
  const m = String(model || '').toLowerCase()
  return /^gpt-[5-9]/.test(m) || /^o[1-9]/.test(m)
}

const clone = (o) => JSON.parse(JSON.stringify(o ?? {}))
const isConfigured = (v) => typeof v === 'string' && v.length > 0

const fmtTime = (iso) => {
  if (!iso) return ''
  try { return new Date(iso).toLocaleString() } catch { return iso }
}

// Read-only display of a stored secret: the server returns it already masked
// (e.g. "set (••••3bbb)"), so showing it never leaks the value but lets an admin
// confirm which credential is live and when it was last changed.
const CurrentSecret = ({ value, meta }) => (
  <Text type="secondary" style={{ fontSize: 12 }}>
    Current:{' '}
    {isConfigured(value)
      ? <Text code style={{ fontSize: 12 }}>{value}</Text>
      : <Text type="warning" style={{ fontSize: 12 }}>not set</Text>}
    {meta?.updated_by && (
      <> · updated by <Text strong>{meta.updated_by}</Text>
        {meta.updated_at ? ` · ${fmtTime(meta.updated_at)}` : ''}</>
    )}
  </Text>
)
const fmtBytes = (n) => {
  n = Number(n || 0)
  if (n < 1024) return `${n} B`
  const u = ['KB', 'MB', 'GB', 'TB']
  let i = -1
  do { n /= 1024; i++ } while (n >= 1024 && i < u.length - 1)
  return `${n.toFixed(1)} ${u[i]}`
}
const usd = (n) => `$${Number(n || 0).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 4 })}`

const ConfigManagement = () => {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [loading, setLoading] = useState(false)
  const [savingKey, setSavingKey] = useState(null)
  const [scheduler, setScheduler] = useState({})
  const [sources, setSources] = useState({})
  const [tools, setTools] = useState({})
  const [llm, setLlm] = useState({})
  const [secrets, setSecrets] = useState({})
  const [configMeta, setConfigMeta] = useState({})
  const [endpoints, setEndpoints] = useState({})
  const [aikidoRaw, setAikidoRaw] = useState('')
  const [savingSecret, setSavingSecret] = useState(false)
  // Provider credentials (write-only form; values masked on read)
  const [relayBase, setRelayBase] = useState('')
  const [relayKey, setRelayKey] = useState('')
  const [openaiKey, setOpenaiKey] = useState('')
  const [savingProviders, setSavingProviders] = useState(false)
  // Per-platform credential form: { [platform]: { relayBase, relayKey, openaiKey } }
  const [platCreds, setPlatCreds] = useState({})
  const [savingPlatform, setSavingPlatform] = useState(null)
  const [usage, setUsage] = useState([])
  const [usageByTool, setUsageByTool] = useState([])
  const [usageTotals, setUsageTotals] = useState({})
  const [logServices, setLogServices] = useState([])
  const [retentionDays, setRetentionDays] = useState(30)
  const [autoCleanup, setAutoCleanup] = useState(true)
  const [logsLoading, setLogsLoading] = useState(false)
  const [clearingSvc, setClearingSvc] = useState(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const { sections, meta } = await getAllConfig()
      setScheduler(clone(sections.scheduler))
      setSources(clone(sections.sources))
      setTools(clone(sections.detection_tools))
      setLlm(clone(sections.llm))
      setSecrets(clone(sections.secrets))
      setConfigMeta(meta || {})
      setEndpoints(clone(sections.endpoints))
    } catch (e) {
      message.error(e.message || 'Failed to load config')
    } finally {
      setLoading(false)
    }
    try {
      const u = await getLlmUsage()
      setUsage(u.by_service_model || [])
      setUsageByTool(u.by_tool || [])
      setUsageTotals(u.totals || {})
    } catch (e) { /* usage is non-critical */ }
  }, [])

  const loadLogs = useCallback(async () => {
    setLogsLoading(true)
    try {
      const r = await getLogs()
      setLogServices(r.services || [])
      setRetentionDays(r.retention_days ?? 30)
      setAutoCleanup(r.auto_cleanup ?? true)
    } catch (e) {
      message.error(e.message || 'Failed to load logs')
    } finally {
      setLogsLoading(false)
    }
  }, [])

  useEffect(() => { if (isAdmin) { load(); loadLogs() } }, [isAdmin, load, loadLogs])

  const save = async (key, value) => {
    setSavingKey(key)
    try {
      await updateConfigSection(key, value)
      message.success(`Saved: ${key}`)
    } catch (e) {
      message.error(e.message || `Failed to save ${key}`)
    } finally {
      setSavingKey(null)
    }
  }

  if (authLoading) return <div style={{ padding: 48, textAlign: 'center' }}><Spin size="large" /></div>
  if (!isAdmin) {
    return (
      <div style={{ maxWidth: 720, margin: '48px auto', padding: '0 16px' }}>
        <Alert type="error" showIcon message="Admin only"
          description="This configuration console is restricted to administrators." />
      </div>
    )
  }

  const providers = secrets?.providers || {}
  const relayCfg = providers.relay || {}
  const openaiCfg = providers.openai || {}
  const byPlatform = providers.by_platform || {}

  const setPlatField = (p, field, v) =>
    setPlatCreds((c) => ({ ...c, [p]: { ...(c[p] || {}), [field]: v } }))

  const savePlatform = async (p, clear = false) => {
    setSavingPlatform(p)
    try {
      let value
      if (clear) {
        value = { by_platform: { [p]: null } }
      } else {
        const f = platCreds[p] || {}
        const own = { relay: {}, openai: {} }
        if ((f.relayBase || '').trim()) own.relay.base_url = f.relayBase.trim()
        if ((f.relayKey || '').trim()) own.relay.api_key = f.relayKey.trim()
        if ((f.openaiKey || '').trim()) own.openai.api_key = f.openaiKey.trim()
        value = { by_platform: { [p]: own } }
      }
      await updateSecret('providers', value)
      message.success(clear ? `${p}: now uses the shared credentials` : `${p}: credentials saved`)
      setPlatCreds((c) => ({ ...c, [p]: {} }))
      load()
    } catch (e) {
      message.error(e.message || 'Save failed')
    } finally { setSavingPlatform(null) }
  }

  // ─────────────────────────── Models tab ───────────────────────────
  const ModelsTab = (
    <>
      <Card size="small" title={<span><RobotOutlined /> LLM model per pipeline</span>}
        style={{ marginBottom: 16 }}
        extra={<Button type="primary" icon={<SaveOutlined />} loading={savingKey === 'llm'}
          onClick={() => save('llm', llm)}>Save models</Button>}>
        <Paragraph type="secondary" style={{ marginBottom: 12 }}>
          Pick the provider (mode) and model for each pipeline. <Tag color="blue">Relay (中转站)</Tag>
          serves every model incl. embeddings; <Tag color="green">OpenAI</Tag> connects to the
          official API. Credentials live in the <b>Providers</b> tab. Changes are live — no rebuild.
        </Paragraph>
        {Object.entries(llm).map(([svc, cfg]) => {
          const isEmbed = svc === 'embedding'
          return (
            <Row key={svc} align="middle" gutter={12} style={{ marginBottom: 12 }}>
              <Col span={5}>
                <Text strong>{isEmbed ? <span><DatabaseOutlined /> embedding</span> : svc}</Text>
              </Col>
              <Col span={6}>
                <Select style={{ width: '100%' }} value={cfg.provider}
                  onChange={(v) => setLlm((l) => ({ ...l, [svc]: { ...l[svc], provider: v } }))}>
                  {PROVIDERS.map((p) => (
                    <Option key={p} value={p}>
                      <Tag color={PROVIDER_COLOR[p]} style={{ marginRight: 4 }}>{p}</Tag>
                      {PROVIDER_LABEL[p]}
                    </Option>
                  ))}
                </Select>
              </Col>
              <Col span={9}>
                <AutoComplete style={{ width: '100%' }} options={MODEL_OPTIONS}
                  value={cfg.model} placeholder="model name"
                  filterOption={(i, o) => o.value.toLowerCase().includes(i.toLowerCase())}
                  onChange={(v) => setLlm((l) => ({ ...l, [svc]: { ...l[svc], model: v } }))} />
              </Col>
              <Col span={4}>
                {!isEmbed && (
                  isAutoReasoning(cfg.model) ? (
                    <Tooltip title="Reasoning model — auto-enabled by the backend regardless of this setting.">
                      <Tag color="purple" icon={<ThunderboltOutlined />}>Reasoning · Auto</Tag>
                    </Tooltip>
                  ) : (
                    <Tooltip title="Enable reasoning-style requests for this model.">
                      <Space>
                        <Switch size="small" checked={!!cfg.reasoning_mode}
                          onChange={(v) => setLlm((l) => ({ ...l, [svc]: { ...l[svc], reasoning_mode: v } }))} />
                        <Text type="secondary">reason</Text>
                      </Space>
                    </Tooltip>
                  )
                )}
              </Col>
            </Row>
          )
        })}
      </Card>
    </>
  )

  // ─────────────────────────── Providers tab ───────────────────────────
  const ProvidersTab = (
    <Card size="small" title={<span><ApiOutlined /> Provider credentials (the 4 modes)</span>}>
      <Alert type="info" showIcon style={{ marginBottom: 16 }}
        message="Shared credentials — the default for every platform that has none of its own (below). Read at runtime, no rebuild."
        description="Keys are write-only and masked after saving. Leave a field blank to keep its current value." />

      <Title level={5}><CloudServerOutlined /> Relay (中转站) &nbsp;
        <Tag color={isConfigured(relayCfg.api_key) ? 'success' : 'default'}>
          {isConfigured(relayCfg.api_key) ? 'configured' : 'not set'}
        </Tag>
      </Title>
      <Paragraph type="secondary" style={{ marginBottom: 8 }}>
        OpenAI-compatible endpoint that serves all chat models + embeddings (provider <Tag color="blue">custom</Tag>).
      </Paragraph>
      <Row gutter={12} style={{ marginBottom: 8 }}>
        <Col span={12}>
          <Text type="secondary">Base URL {isConfigured(relayCfg.base_url) && <Tag>{relayCfg.base_url}</Tag>}</Text>
          <Input value={relayBase} placeholder="https://api.umodelverse.ai/v1"
            onChange={(e) => setRelayBase(e.target.value)} />
        </Col>
        <Col span={12}>
          <Text type="secondary">API Key</Text>
          <Input.Password value={relayKey} placeholder="leave blank to keep current"
            onChange={(e) => setRelayKey(e.target.value)} />
          <div style={{ marginTop: 4 }}>
            <CurrentSecret value={relayCfg.api_key} meta={configMeta.secrets} />
          </div>
        </Col>
      </Row>

      <Divider />
      <Title level={5}><ThunderboltOutlined /> OpenAI (official) &nbsp;
        <Tag color={isConfigured(openaiCfg.api_key) ? 'success' : 'default'}>
          {isConfigured(openaiCfg.api_key) ? 'configured' : 'not set'}
        </Tag>
      </Title>
      <Paragraph type="secondary" style={{ marginBottom: 8 }}>
        Direct OpenAI API key (provider <Tag color="green">openai</Tag>) — used when a pipeline is set to that mode.
      </Paragraph>
      <Row gutter={12} style={{ marginBottom: 12 }}>
        <Col span={12}>
          <Text type="secondary">API Key</Text>
          <Input.Password value={openaiKey} placeholder="sk-... (leave blank to keep current)"
            onChange={(e) => setOpenaiKey(e.target.value)} />
          <div style={{ marginTop: 4 }}>
            <CurrentSecret value={openaiCfg.api_key} meta={configMeta.secrets} />
          </div>
        </Col>
      </Row>

      <Button type="primary" icon={<SaveOutlined />} loading={savingProviders}
        disabled={!relayBase && !relayKey && !openaiKey}
        onClick={async () => {
          setSavingProviders(true)
          try {
            const payload = { relay: {}, openai: {} }
            if (relayBase.trim()) payload.relay.base_url = relayBase.trim()
            if (relayKey.trim()) payload.relay.api_key = relayKey.trim()
            if (openaiKey.trim()) payload.openai.api_key = openaiKey.trim()
            await updateSecret('providers', payload)
            message.success('Provider credentials saved')
            setRelayBase(''); setRelayKey(''); setOpenaiKey('')
            load()
          } catch (e) {
            message.error(e.message || 'Save failed')
          } finally { setSavingProviders(false) }
        }}>Save credentials</Button>

      <Divider />
      <Title level={5}><ApiOutlined /> Per-platform credentials</Title>
      <Alert type="warning" showIcon style={{ marginBottom: 12 }}
        message="Give each platform its own key so one platform using up its quota cannot stop the others."
        description={<>A platform uses its own value for every field set here and the shared
          credentials above for the rest. Which provider (relay or OpenAI) a platform calls is
          still chosen in the <b>Models</b> tab. <b>Use shared</b> removes the platform's own values.</>} />
      {CREDENTIAL_PLATFORMS.map(({ key: p, label }) => {
        const own = byPlatform[p] || {}
        const ownRelay = own.relay || {}
        const ownOpenai = own.openai || {}
        const f = platCreds[p] || {}
        const hasOwn = isConfigured(ownRelay.api_key) || isConfigured(ownRelay.base_url) ||
          isConfigured(ownOpenai.api_key)
        const dirty = !!((f.relayBase || '').trim() || (f.relayKey || '').trim() || (f.openaiKey || '').trim())
        return (
          <Card key={p} size="small" style={{ marginBottom: 12 }}
            title={<span>{label} &nbsp;
              <Tag color={hasOwn ? 'success' : 'default'}>{hasOwn ? 'own credentials' : 'uses shared'}</Tag></span>}
            extra={<Space>
              <Popconfirm title={`Remove ${p}'s own credentials and use the shared ones?`}
                disabled={!hasOwn} onConfirm={() => savePlatform(p, true)}>
                <Button size="small" disabled={!hasOwn} loading={savingPlatform === p}>Use shared</Button>
              </Popconfirm>
              <Button size="small" type="primary" icon={<SaveOutlined />} disabled={!dirty}
                loading={savingPlatform === p} onClick={() => savePlatform(p)}>Save</Button>
            </Space>}>
            <Row gutter={12}>
              <Col span={8}>
                <Text type="secondary">Relay base URL</Text>
                <Input value={f.relayBase || ''} placeholder="blank = keep / shared"
                  onChange={(e) => setPlatField(p, 'relayBase', e.target.value)} />
                <div style={{ marginTop: 4 }}><CurrentSecret value={ownRelay.base_url} /></div>
              </Col>
              <Col span={8}>
                <Text type="secondary">Relay API key</Text>
                <Input.Password value={f.relayKey || ''} placeholder="blank = keep / shared"
                  onChange={(e) => setPlatField(p, 'relayKey', e.target.value)} />
                <div style={{ marginTop: 4 }}><CurrentSecret value={ownRelay.api_key} /></div>
              </Col>
              <Col span={8}>
                <Text type="secondary">OpenAI API key</Text>
                <Input.Password value={f.openaiKey || ''} placeholder="blank = keep / shared"
                  onChange={(e) => setPlatField(p, 'openaiKey', e.target.value)} />
                <div style={{ marginTop: 4 }}><CurrentSecret value={ownOpenai.api_key} /></div>
              </Col>
            </Row>
          </Card>
        )
      })}

      <Divider />
      <Title level={5}><CloudServerOutlined /> GPU scanner (llm_guard)</Title>
      <Paragraph type="secondary" style={{ marginBottom: 8 }}>
        Endpoint the SkillGuard <Text code>llm_guard</Text> tool calls (<Text code>POST &lt;url&gt;/scan/skill</Text>).
        On Tailscale, so the IP/port can change — edit it here, no rebuild.
      </Paragraph>
      <Space.Compact style={{ width: '100%', maxWidth: 520, marginBottom: 8 }}>
        <Input value={endpoints?.gpu_scanner_url || ''} placeholder="http://100.103.66.1:8000"
          onChange={(e) => setEndpoints((s) => ({ ...s, gpu_scanner_url: e.target.value }))} />
        <Button type="primary" icon={<SaveOutlined />} loading={savingKey === 'endpoints'}
          onClick={() => save('endpoints', endpoints)}>Save</Button>
      </Space.Compact>
    </Card>
  )

  // ─────────────────────────── Pipelines tab ───────────────────────────
  const PipelinesTab = (
    <>
      <Card size="small" title={<span><ClockCircleOutlined /> Collection scheduler</span>}
        style={{ marginBottom: 16 }}
        extra={<Button type="primary" icon={<SaveOutlined />} loading={savingKey === 'scheduler'}
          onClick={() => save('scheduler', scheduler)}>Save</Button>}>
        {Object.entries(scheduler).map(([svc, cfg]) => (
          <Row key={svc} align="middle" gutter={16} style={{ marginBottom: 12 }}>
            <Col span={7}><Text strong>{svc}</Text></Col>
            <Col span={7}>
              <Switch checked={!!cfg.enabled} checkedChildren="Running" unCheckedChildren="Paused"
                onChange={(v) => setScheduler((s) => ({ ...s, [svc]: { ...s[svc], enabled: v } }))} />
            </Col>
            <Col span={10}>
              {('interval_days' in cfg) ? (
                <Space>
                  <Text type="secondary">every</Text>
                  <InputNumber min={1} value={cfg.interval_days} addonAfter="days"
                    onChange={(v) => setScheduler((s) => ({ ...s, [svc]: { ...s[svc], interval_days: v } }))} />
                </Space>
              ) : (
                <Space>
                  <Text type="secondary">interval</Text>
                  <InputNumber min={30} step={30} value={cfg.interval_sec} addonAfter="sec"
                    onChange={(v) => setScheduler((s) => ({ ...s, [svc]: { ...s[svc], interval_sec: v } }))} />
                  <Text type="secondary">≈ {Math.round((cfg.interval_sec || 0) / 60)} min</Text>
                </Space>
              )}
            </Col>
          </Row>
        ))}
      </Card>

      <Card size="small" title={<span><DatabaseOutlined /> Collection sources</span>}
        extra={<Button type="primary" icon={<SaveOutlined />} loading={savingKey === 'sources'}
          onClick={() => save('sources', sources)}>Save</Button>}>
        <Paragraph type="secondary" style={{ marginBottom: 8 }}>
          Toggle each data source. e.g. disable SkillsMP (high-volume) while keeping ClawHub.
        </Paragraph>
        {Object.entries(sources).map(([grp, m]) => (
          <Row key={grp} align="middle" style={{ marginBottom: 8 }}>
            <Col span={6}><Text strong>{grp}</Text></Col>
            <Col span={18}>
              <Space wrap size={[24, 8]}>
                {Object.entries(m || {}).map(([name, on]) => (
                  <Space key={name}>
                    <Switch size="small" checked={!!on}
                      onChange={(v) => setSources((s) => ({ ...s, [grp]: { ...s[grp], [name]: v } }))} />
                    <Text>{name}</Text>
                  </Space>
                ))}
              </Space>
            </Col>
          </Row>
        ))}
      </Card>
    </>
  )

  // ─────────────────────────── Detection tools tab ───────────────────────────
  const ToolsTab = (
    <Card size="small" title={<span><ToolOutlined /> Detection tools (enable / pause)</span>}
      extra={<Button type="primary" icon={<SaveOutlined />} loading={savingKey === 'detection_tools'}
        onClick={() => save('detection_tools', tools)}>Save</Button>}>
      {Object.entries(tools).map(([group, toolMap]) => (
        <div key={group} style={{ marginBottom: 16 }}>
          <Text strong>{TOOL_GROUP_LABEL[group] || group}</Text>
          <Divider style={{ margin: '8px 0' }} />
          <Space wrap size={[24, 8]}>
            {Object.entries(toolMap).map(([tool, on]) => (
              <Space key={tool}>
                <Switch size="small" checked={!!on}
                  onChange={(v) => setTools((t) => ({ ...t, [group]: { ...t[group], [tool]: v } }))} />
                <Text>{tool}</Text>
              </Space>
            ))}
          </Space>
        </div>
      ))}
    </Card>
  )

  // ─────────────────────────── Cost tab ───────────────────────────
  const CostTab = (
    <>
      <Row gutter={16} style={{ marginBottom: 16 }}>
        <Col span={6}>
          <Card size="small"><Statistic title="Total cost (USD)" value={usageTotals.cost_usd || 0}
            precision={4} prefix="$" valueStyle={{ color: '#cf1322' }} /></Card>
        </Col>
        <Col span={6}>
          <Card size="small"><Statistic title="Total calls" value={usageTotals.calls || 0} /></Card>
        </Col>
        <Col span={6}>
          <Card size="small"><Statistic title="Total tokens" value={usageTotals.total_tokens || 0} /></Card>
        </Col>
        <Col span={6}>
          <Card size="small"><Statistic title="Cached tokens" value={usageTotals.cached_tokens || 0}
            valueStyle={{ color: '#3f8600' }} /></Card>
        </Col>
      </Row>

      <Card size="small" title={<span><DollarOutlined /> Cost by detection tool</span>} style={{ marginBottom: 16 }}
        extra={<Button icon={<ReloadOutlined />} size="small" onClick={load}>Refresh</Button>}>
        <Table size="small" rowKey="tool" dataSource={usageByTool} pagination={false}
          locale={{ emptyText: 'No LLM calls recorded yet' }}
          columns={[
            { title: 'Detection tool', dataIndex: 'tool', render: (t) => <Tag color="volcano">{t}</Tag> },
            { title: 'Calls', dataIndex: 'calls' },
            { title: 'Tokens', dataIndex: 'total_tokens', render: (v) => v.toLocaleString() },
            { title: 'Cost (USD)', dataIndex: 'cost_usd', render: (v) => <b>{usd(v)}</b>,
              sorter: (a, b) => a.cost_usd - b.cost_usd, defaultSortOrder: 'descend' },
          ]} />
      </Card>

      <Card size="small" title={<span><RobotOutlined /> Detail by service / model</span>}>
        <Table size="small" rowKey={(r) => `${r.service}|${r.tool}|${r.model}`} dataSource={usage} pagination={false}
          locale={{ emptyText: 'No LLM calls recorded yet' }}
          columns={[
            { title: 'Service', dataIndex: 'service' },
            { title: 'Tool', dataIndex: 'tool', render: (t) => <Tag>{t}</Tag> },
            { title: 'Model', dataIndex: 'model',
              render: (m, r) => <span>{m} {!r.priced && <Tooltip title="No price configured"><Tag color="orange">unpriced</Tag></Tooltip>}</span> },
            { title: 'Calls', dataIndex: 'calls' },
            { title: 'Prompt', dataIndex: 'prompt_tokens', render: (v) => v.toLocaleString() },
            { title: 'Cached', dataIndex: 'cached_tokens',
              render: (v) => v ? <Tooltip title="Cached prompt tokens (billed at cheaper cache rate)"><Tag color="green">{v.toLocaleString()}</Tag></Tooltip> : '0' },
            { title: 'Completion', dataIndex: 'completion_tokens', render: (v) => v.toLocaleString() },
            { title: 'Cost (USD)', dataIndex: 'cost_usd', render: (v) => usd(v),
              sorter: (a, b) => a.cost_usd - b.cost_usd, defaultSortOrder: 'descend' },
          ]} />
      </Card>
    </>
  )

  // ─────────────────────────── Secrets tab ───────────────────────────
  const SecretsTab = (
    <Card size="small" title={<span><LockOutlined /> Aikido cookies (IntelliRadar)</span>}>
      <Paragraph type="secondary" style={{ marginBottom: 8 }}>
        Paste the <Text strong>complete cookie string</Text> from DevTools (Application → Cookies →
        app.aikido.dev), exactly as copied — the server extracts the <Text code>auth</Text> token
        automatically. Takes effect on IntelliRadar's next crawl, no rebuild.
      </Paragraph>
      {(() => {
        const aik = secrets?.aikido_cookies || {}
        const masked = aik.raw || aik.auth
        return (
          <div style={{ marginBottom: 8 }}>
            <Tag color={isConfigured(masked) ? 'success' : 'default'} style={{ marginRight: 8 }}>
              {isConfigured(masked) ? 'configured' : 'not set'}
            </Tag>
            <CurrentSecret value={masked} meta={configMeta.secrets} />
          </div>
        )
      })()}
      <Input.TextArea rows={4} value={aikidoRaw}
        placeholder="locale=en; ...; auth=eyJ...; intercom-session-...=..."
        onChange={(e) => setAikidoRaw(e.target.value)} style={{ marginBottom: 8 }} />
      <Button type="primary" icon={<SaveOutlined />} loading={savingSecret}
        disabled={!aikidoRaw.trim()}
        onClick={async () => {
          setSavingSecret(true)
          try {
            const t = aikidoRaw.trim()
            let v
            try { const p = JSON.parse(t); v = (p && typeof p === 'object') ? p : { raw: t } }
            catch { v = { raw: t } }
            await updateSecret('aikido_cookies', v)
            message.success('Aikido cookies saved')
            setAikidoRaw('')
            load()
          } catch (e) {
            message.error(e.message || 'Save failed')
          } finally { setSavingSecret(false) }
        }}>Save aikido cookies</Button>
    </Card>
  )

  // ─────────────────────────── Logs tab ───────────────────────────
  const totalLogBytes = logServices.reduce((s, x) => s + (x.size_bytes || 0), 0)
  const LogsTab = (
    <>
      <Card size="small" title={<span><FileTextOutlined /> Log retention</span>} style={{ marginBottom: 16 }}
        extra={
          <Space>
            <Popconfirm title={`Delete logs older than ${retentionDays} days across all services?`}
              onConfirm={async () => {
                try { const r = await runLogCleanup(); message.success(`Cleaned ${r.deleted_files} files, freed ${fmtBytes(r.freed_bytes)}`); loadLogs() }
                catch (e) { message.error(e.message || 'Cleanup failed') }
              }}>
              <Button icon={<ClearOutlined />}>Run cleanup now</Button>
            </Popconfirm>
            <Button type="primary" icon={<SaveOutlined />} loading={savingKey === 'logs'}
              onClick={() => save('logs', { retention_days: retentionDays, auto_cleanup: autoCleanup })}>Save</Button>
          </Space>
        }>
        <Paragraph type="secondary" style={{ marginBottom: 12 }}>
          The backend deletes log files older than the retention period once a day. You can also clear
          any service's logs on demand below (the currently-active log is preserved).
        </Paragraph>
        <Space size={32} wrap>
          <Space>
            <Switch checked={autoCleanup} checkedChildren="Auto" unCheckedChildren="Off"
              onChange={setAutoCleanup} />
            <Text type="secondary">daily auto-cleanup</Text>
          </Space>
          <Space>
            <Text type="secondary">delete logs older than</Text>
            <InputNumber min={1} max={365} value={retentionDays} addonAfter="days"
              onChange={(v) => setRetentionDays(v || 30)} />
          </Space>
          <Statistic title="Total log usage" value={fmtBytes(totalLogBytes)} valueStyle={{ fontSize: 18 }} />
        </Space>
      </Card>

      <Card size="small" title={<span><FileTextOutlined /> Per-service logs</span>}
        extra={<Button icon={<ReloadOutlined />} size="small" loading={logsLoading} onClick={loadLogs}>Refresh</Button>}>
        <Table size="small" rowKey="service" dataSource={logServices} pagination={false} loading={logsLoading}
          locale={{ emptyText: 'No logs found' }}
          columns={[
            { title: 'Service', dataIndex: 'service', render: (s) => <Text strong>{s}</Text> },
            { title: 'Size', dataIndex: 'size_bytes',
              render: (v, r) => r.partial
                ? <Tooltip title="Very large dir — size is a partial lower-bound"><span>≥ {fmtBytes(v)} <Tag color="orange">huge</Tag></span></Tooltip>
                : fmtBytes(v),
              sorter: (a, b) => a.size_bytes - b.size_bytes, defaultSortOrder: 'descend' },
            { title: 'Files', dataIndex: 'file_count', render: (n, r) => `${(n || 0).toLocaleString()}${r.partial ? '+' : ''}` },
            { title: 'Newest', dataIndex: 'newest_mtime',
              render: (t) => t ? new Date(t * 1000).toLocaleString() : '—' },
            { title: 'Action', key: 'action', render: (_, r) => (
              <Popconfirm title={`Clear ${r.service} logs? (keeps the active log; ${fmtBytes(r.size_bytes)} across ${(r.file_count||0).toLocaleString()} files)`}
                okText="Clear" okButtonProps={{ danger: true }}
                onConfirm={async () => {
                  setClearingSvc(r.service)
                  try { const res = await clearServiceLogs(r.service); message.success(`${r.service}: deleted ${res.deleted_files} files, freed ${fmtBytes(res.freed_bytes)}`); loadLogs() }
                  catch (e) { message.error(e.message || 'Clear failed') }
                  finally { setClearingSvc(null) }
                }}>
                <Button danger size="small" icon={<DeleteOutlined />} loading={clearingSvc === r.service}>Clear</Button>
              </Popconfirm>
            ) },
          ]} />
      </Card>
    </>
  )

  const tabItems = [
    { key: 'models', label: <span><RobotOutlined /> Models</span>, children: ModelsTab },
    { key: 'providers', label: <span><ApiOutlined /> Providers</span>, children: ProvidersTab },
    { key: 'pipelines', label: <span><ClockCircleOutlined /> Pipelines</span>, children: PipelinesTab },
    { key: 'tools', label: <span><ToolOutlined /> Detection tools</span>, children: ToolsTab },
    { key: 'cost', label: <span><DollarOutlined /> Cost</span>, children: CostTab },
    { key: 'logs', label: <span><FileTextOutlined /> Logs</span>, children: LogsTab },
    { key: 'secrets', label: <span><LockOutlined /> Secrets</span>, children: SecretsTab },
  ]

  return (
    <div style={{ maxWidth: 1080, margin: '24px auto', padding: '0 16px' }}>
      <Space style={{ width: '100%', justifyContent: 'space-between', marginBottom: 4 }}>
        <Title level={3} style={{ margin: 0 }}><SettingOutlined /> Platform Configuration</Title>
        <Space>
          <Statistic value={usageTotals.cost_usd || 0} precision={2} prefix="$"
            valueStyle={{ fontSize: 18, color: '#cf1322' }} title="Spend" />
          <Button icon={<ReloadOutlined />} onClick={load} loading={loading}>Reload</Button>
        </Space>
      </Space>
      <Paragraph type="secondary">
        Changes apply at runtime — services pick them up on their next cycle, no container rebuild.
      </Paragraph>
      <Spin spinning={loading}>
        <Tabs defaultActiveKey="models" items={tabItems} />
      </Spin>
    </div>
  )
}

export default ConfigManagement
