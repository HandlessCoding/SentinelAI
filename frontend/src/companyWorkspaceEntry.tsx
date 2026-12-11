import { createRoot } from 'react-dom/client'
import { CompanyWorkspaceView } from './CompanyWorkspace'
import './styles.css'

const query = new URLSearchParams(window.location.search)
const id = query.get('id') ?? ''
const alert = query.get('alert') ?? ''
const initialAlertId = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(alert) ? alert : null
const workspaceId = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id) ? id : ''
createRoot(document.getElementById('root')!).render(workspaceId
  ? <CompanyWorkspaceView workspaceId={workspaceId} initialAlertId={initialAlertId} />
  : <main className="workspace"><h1>Company workspace</h1><p>Open a valid workspace link.</p></main>)
