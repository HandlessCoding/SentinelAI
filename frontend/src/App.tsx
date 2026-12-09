import {
  Activity, ArrowUp, FileSearch, LayoutDashboard, Menu, NotebookPen, RefreshCw,
  Network, ScanLine, Server, Shield, ShieldAlert, X,
} from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type KeyboardEvent, type ReactNode, type RefObject } from 'react'
import { Analyze } from './Analyze'
import { Alerts, Overview } from './Alerts'
import { Investigations } from './Investigations'
import { api, type ModelInfo, type OverviewSummary } from './api'
import { LocalSessionGate } from './LocalSession'
import { State, useResource } from './shared'
import { Traffic } from './Traffic'

const pages = {
  overview: { label: 'Overview', icon: LayoutDashboard, title: 'Security overview', detail: 'Track model detections and the investigations they lead to.' },
  alerts: { label: 'Alerts', icon: ShieldAlert, title: 'Alerts', detail: 'Review and triage suspected attacks from saved analyses.' },
  traffic: { label: 'Network Traffic', icon: Network, title: 'Network traffic', detail: 'Inspect Zeek flows, source health, reviewed ground truth, and rule findings.' },
  incidents: { label: 'Incidents', icon: FileSearch, title: 'Incidents', detail: 'Open an investigation, link alerts, and update its status.' },
  notes: { label: 'Analyst Notes', icon: NotebookPen, title: 'Analyst notes', detail: 'Read and add notes within an investigation.' },
  analyze: { label: 'Analyze', icon: ScanLine, title: 'Analyze records', detail: 'Score prepared network records with the local Random Forest model.' },
}
type Page = keyof typeof pages
const pageList = Object.keys(pages) as Page[]

function readRoute() {
  const [path, selected, initialAlert] = window.location.hash.slice(1).split('/')
  const page: Page = pageList.includes(path as Page) ? path as Page : 'overview'
  return { page, selected, initialAlert }
}

export default function App() {
  return <LocalSessionGate dashboard={(signOut, busy) => <Dashboard sessionAction={signOut &&
    <button className="button secondary" disabled={busy} onClick={signOut}>
      {busy ? 'Signing out…' : 'Sign out'}
    </button>} />} />
}

function wrapSidebarTab(event: KeyboardEvent<HTMLElement>, sidebar: HTMLElement | null) {
  const first = sidebar?.querySelector<HTMLElement>('.brand')
  const last = sidebar?.querySelector<HTMLElement>('nav a:last-child')
  const boundary = event.shiftKey ? first : last
  if (document.activeElement === boundary) {
    event.preventDefault()
    const opposite = event.shiftKey ? last : first
    opposite?.focus()
  }
}

function Dashboard({ sessionAction }: { sessionAction: ReactNode }) {
  const [route, setRoute] = useState(readRoute)
  const { page, selected } = route
  const detailOpen = Boolean(selected) && (page === 'alerts' || page === 'traffic')
  const [revision, setRevision] = useState(0)
  const [menuOpen, setMenuOpen] = useState(false)
  const [connection, setConnection] = useState<'checking' | 'online' | 'offline'>('checking')
  const main = useRef<HTMLElement>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  const openNavigation = useRef<HTMLButtonElement>(null)
  const sidebar = useRef<HTMLElement>(null)
  const restoreMenuFocus = useRef(false)
  const previousPage = useRef(page)
  const refresh = useCallback(() => setRevision(value => value + 1), [])

  const closeMenu = useCallback((restoreFocus = true) => {
    restoreMenuFocus.current = restoreFocus
    setMenuOpen(false)
  }, [])

  useEffect(() => {
    function updateRoute() {
      setRoute(readRoute())
      closeMenu(false)
    }
    window.addEventListener('hashchange', updateRoute)
    return () => window.removeEventListener('hashchange', updateRoute)
  }, [closeMenu])

  useEffect(() => {
    if (page !== previousPage.current && !detailOpen) main.current?.focus()
    previousPage.current = page
  }, [page, detailOpen])

  useEffect(() => {
    if (!menuOpen) {
      if (restoreMenuFocus.current) openNavigation.current?.focus()
      restoreMenuFocus.current = false
      return
    }
    sidebar.current?.querySelector<HTMLElement>('nav a[aria-current="page"]')?.focus()
    const mobile = window.matchMedia?.('(max-width: 790px)')
    const closeOnDesktop = (event: MediaQueryListEvent) => {
      if (!event.matches) closeMenu(false)
    }
    mobile?.addEventListener('change', closeOnDesktop)
    return () => mobile?.removeEventListener('change', closeOnDesktop)
  }, [menuOpen, closeMenu])

  function handleMenuKeys(event: KeyboardEvent<HTMLElement>) {
    if (!menuOpen || event.defaultPrevented) return
    if (event.key === 'Escape') {
      event.preventDefault()
      closeMenu()
    } else if (event.key === 'Tab') {
      wrapSidebarTab(event, sidebar.current)
    }
  }

  useEffect(() => {
    const controller = new AbortController()
    let checking = false
    async function check() {
      if (checking) return
      checking = true
      try {
        await api.health(controller.signal)
        if (!controller.signal.aborted) setConnection('online')
      } catch {
        if (!controller.signal.aborted) setConnection('offline')
      } finally {
        checking = false
      }
    }
    void check()
    const timer = window.setInterval(check, 25000)
    return () => {
      controller.abort()
      window.clearInterval(timer)
    }
  }, [revision])

  const model = useResource(api.model, undefined, revision, false)
  const overview = useResource(page === 'overview' ? api.overview : null, undefined, revision)
  return <div className="shell">
    {!menuOpen && <a className="skip-link" href="#main-content" onClick={event => {
      event.preventDefault()
      main.current?.focus()
    }}>Skip to main content</a>}
    {menuOpen && <div className="mobile-overlay" onClick={() => closeMenu()} aria-hidden="true" />}
    <DashboardSidebar page={page} menuOpen={menuOpen} sidebar={sidebar} closeMenu={closeMenu}
      handleMenuKeys={handleMenuKeys} model={model} />
    <div className="workspace" inert={menuOpen}>
      <DashboardHeader page={page} menuOpen={menuOpen} openNavigation={openNavigation}
        openMenu={() => setMenuOpen(true)} connection={connection} />
      <main id="main-content" ref={main} tabIndex={-1}>
        <DashboardHeading page={page} refresh={refresh} sessionAction={sessionAction} heading={heading} />
        <DashboardContent route={route} revision={revision} refresh={refresh} model={model.value} overview={overview} />
      </main>
      <BackToTop hidden={menuOpen || detailOpen} heading={heading} />
    </div>
  </div>
}

function DashboardSidebar({ page, menuOpen, sidebar, closeMenu, handleMenuKeys, model }: {
  page: Page; menuOpen: boolean; sidebar: RefObject<HTMLElement | null>; closeMenu: (restore?: boolean) => void
  handleMenuKeys: (event: KeyboardEvent<HTMLElement>) => void; model: ReturnType<typeof useResource<ModelInfo>>
}) {
  return <aside className={'sidebar' + (menuOpen ? ' mobile-open' : '')} id="workspace-sidebar" ref={sidebar}
      role={menuOpen ? 'dialog' : undefined} aria-label={menuOpen ? 'Workspace navigation' : undefined}
      aria-modal={menuOpen ? true : undefined} onKeyDown={handleMenuKeys}>
      <a className="brand" href="#overview" onClick={() => closeMenu(page === 'overview')}><span className="brand-icon"><Shield size={23} /></span><span>Sentinel<span>AI</span><small>Security Operations</small></span></a>
      <button className="icon-button sidebar-close" aria-label="Close menu" onClick={() => closeMenu()}><X size={18} /></button>
      <nav aria-label="Workspace">
        {pageList.map(name => {
          const { icon: Icon, label } = pages[name]
          return <a key={name} className={page === name ? 'active' : ''} href={'#' + name} aria-current={page === name ? 'page' : undefined}
            onClick={() => closeMenu(page === name)}><Icon size={19} /><span>{label}</span></a>
        })}
      </nav>
      <div className="sidebar-footer"><div className="server-icon"><Server size={18} /></div><div><strong>Local workspace</strong>
        <small>{model.value?.model_version ?? (model.loading ? 'Checking model…' : 'Model unavailable')}</small></div></div>
    </aside>
}

function DashboardHeader({ page, menuOpen, openNavigation, openMenu, connection }: {
  page: Page; menuOpen: boolean; openNavigation: RefObject<HTMLButtonElement | null>; openMenu: () => void
  connection: 'checking' | 'online' | 'offline'
}) {
  return <header className="topbar">
        <div><button className="icon-button mobile-menu" ref={openNavigation} onClick={openMenu}
          aria-label="Open navigation" aria-expanded={menuOpen} aria-controls="workspace-sidebar">
          {menuOpen ? <X size={22} /> : <Menu size={22} />}
        </button><Activity size={19} className="topbar-mark" /><span className="topbar-label">Operations</span><span className="topbar-divider">/</span><strong>{pages[page].label}</strong></div>
        <span className={'connection connection-' + connection} role="status"><i />
          {connection === 'checking' ? 'Checking API' : connection === 'online' ? 'API connected' : 'API offline'}
        </span>
      </header>
}

function DashboardHeading({ page, refresh, sessionAction, heading }: {
  page: Page; refresh: () => void; sessionAction: ReactNode; heading: RefObject<HTMLHeadingElement | null>
}) {
  const current = pages[page]
  return <div className="page-heading">
          <div><h1 ref={heading} tabIndex={-1}>{current.title}</h1><p>{current.detail}</p></div>
          <div className="page-actions">
            {sessionAction}
            <button className="button secondary" onClick={refresh}><RefreshCw size={17} />Refresh</button>
            {page !== 'analyze' && page !== 'traffic' && <a className="button primary" href="#analyze"><ScanLine size={17} />Analyze records</a>}
          </div>
        </div>
}

function DashboardContent({ route, revision, refresh, model, overview }: {
  route: ReturnType<typeof readRoute>; revision: number; refresh: () => void; model?: ModelInfo
  overview: ReturnType<typeof useResource<OverviewSummary>>
}) {
  const { page, selected, initialAlert } = route
  switch (page) {
    case 'analyze': return <Analyze model={model} refresh={refresh} />
    case 'traffic': return <Traffic selected={selected} revision={revision} refresh={refresh} />
    case 'alerts': return <Alerts selected={selected} revision={revision} />
    case 'incidents':
    case 'notes': return <Investigations selected={selected} initialAlert={initialAlert} mode={page} change={refresh} revision={revision} />
    case 'overview': return <OverviewContent overview={overview} refresh={refresh} />
  }
}

function OverviewContent({ overview, refresh }: { overview: ReturnType<typeof useResource<OverviewSummary>>; refresh: () => void }) {
  return <>
    {overview.loading && <div className="panel"><State kind="loading" title="Loading workspace data" /></div>}
    {overview.error && <div className="panel"><State kind="error" title="Could not load overview" detail={overview.error}>
      <button className="button secondary" onClick={refresh}>Retry</button>
    </State></div>}
    {overview.value && <Overview summary={overview.value} />}
  </>
}

function BackToTop({ hidden, heading }: { hidden: boolean; heading: RefObject<HTMLHeadingElement | null> }) {
  const [visible, setVisible] = useState(false)

  useEffect(() => {
    function update() {
      setVisible(window.scrollY >= window.innerHeight)
    }
    update()
    window.addEventListener('scroll', update, { passive: true })
    window.addEventListener('resize', update)
    return () => {
      window.removeEventListener('scroll', update)
      window.removeEventListener('resize', update)
    }
  }, [])

  if (!visible || hidden) return null
  return <button type="button" className="button back-to-top" onClick={() => {
    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    heading.current?.focus({ preventScroll: true })
    window.scrollTo({ top: 0, behavior: reducedMotion ? 'instant' : 'smooth' })
  }}><ArrowUp size={17} aria-hidden="true" />Back to top</button>
}
