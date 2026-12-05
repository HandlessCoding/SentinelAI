import { ClipboardList, Download, FileSearch, MessageSquarePlus, Plus } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { api, type Alert, type Incident, type IncidentFilter, type IncidentPage, type IncidentStatus } from './api'
import { dateTime, message, percentage, shortId, State, Status, statuses, useResource } from './shared'

function downloadIncidentReport(incident: Incident) {
  const report = {
    schema_version: 1,
    id: incident.id,
    status: incident.status,
    created_at: incident.created_at,
    updated_at: incident.updated_at,
    suspected_alert_ids: incident.alert_ids,
  }
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {
    type: 'application/json;charset=utf-8',
  }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'incident-report.json'
  try {
    document.body.append(link)
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 0)
  }
}

function IncidentForm({ unassigned, initialAlert, incident, change }: {
  unassigned: Alert[]; initialAlert?: string; incident?: Incident; change: () => void
}) {
  const [title, setTitle] = useState(incident?.title ?? '')
  const [description, setDescription] = useState(incident?.description ?? '')
  const [status, setStatus] = useState<IncidentStatus>(incident?.status ?? 'open')
  const [selected, setSelected] = useState(() => unassigned.some(alert => alert.id === initialAlert) ? [initialAlert!] : [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  async function save(event: FormEvent) {
    event.preventDefault()
    if (!title.trim() || (!incident && !selected.length)) {
      setError('Provide a title and select at least one alert for a new incident.')
      return
    }
    const details = { title: title.trim(), description: description.trim() || null }
    const routeAtSubmit = window.location.hash
    setBusy(true)
    setSaved(false)
    setError('')
    try {
      if (incident) {
        await api.updateIncident(incident.id, { ...details, status })
        if (mounted.current) setSaved(true)
      } else {
        const result = await api.createIncident({ ...details, alert_ids: selected })
        if (mounted.current && window.location.hash === routeAtSubmit) window.location.hash = 'incidents/' + result.id
      }
      change()
    } catch (error) {
      if (mounted.current) setError(message(error))
    } finally {
      if (mounted.current) setBusy(false)
    }
  }

  return <form className="field-stack" onSubmit={save}>
    <label>Title<input value={title} onChange={event => setTitle(event.target.value)} maxLength={160} required /></label>
    <label>Description<textarea value={description} onChange={event => setDescription(event.target.value)} maxLength={4000} rows={3} placeholder="Add investigation context" /></label>
    {incident ? <label>Status<select value={status} onChange={event => setStatus(event.target.value as IncidentStatus)}>
      {(['open', 'investigating', 'resolved'] as const).map(key => <option value={key} key={key}>{statuses[key]}</option>)}
    </select></label> : <fieldset>
      <legend>Link unassigned alerts</legend>
      {unassigned.length ? <div className="alert-picker">{unassigned.map(alert => <label key={alert.id} className="pick-row">
        <input type="checkbox" checked={selected.includes(alert.id)}
          disabled={selected.length >= 100 && !selected.includes(alert.id)}
          onChange={event => setSelected(values => event.target.checked ? [...values, alert.id] : values.filter(id => id !== alert.id))} />
        <span>Suspected attack <small>#{shortId(alert.id)}</small></span>
        <strong>{percentage(alert.attack_probability)}</strong>
      </label>)}</div> : <p className="muted">No unassigned alerts are available.</p>}
    </fieldset>}
    {error && <p className="inline-error" role="alert">{error}</p>}
    {saved && <p className="success" role="status">Incident updated.</p>}
    <button className="button primary" disabled={busy || (!incident && !unassigned.length)}>
      {busy ? 'Saving…' : incident ? 'Save changes' : 'Create incident'}
    </button>
  </form>
}

function NotePanel({ incident, change }: { incident: Incident; change: () => void }) {
  const [author, setAuthor] = useState('')
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function addNote(event: FormEvent) {
    event.preventDefault()
    if (!author.trim() || !text.trim()) {
      setError('An analyst name and note are required.')
      return
    }
    setBusy(true)
    setError('')
    try {
      await api.addNote(incident.id, { author: author.trim(), text: text.trim() })
      setText(current => current === text ? '' : current)
      change()
    } catch (error) {
      setError(message(error))
    } finally {
      setBusy(false)
    }
  }

  return <>
    {incident.notes.length ? <ul className="notes">{incident.notes.map(note =>
      <li key={note.id}><span className="note-avatar">{note.author.slice(0, 2).toUpperCase()}</span>
        <div><strong>{note.author}</strong><time dateTime={note.created_at}>{dateTime(note.created_at)}</time><p>{note.text}</p></div>
      </li>)}</ul> : <State title="No notes yet" detail="Add the first note for this investigation." />}
    <form className="field-stack note-form" onSubmit={addNote}>
      <label>Analyst name<input required maxLength={80} value={author} onChange={event => setAuthor(event.target.value)} /></label>
      <label>Investigation note<textarea required maxLength={4000} rows={4} value={text} onChange={event => setText(event.target.value)} /></label>
      {error && <p className="inline-error" role="alert">{error}</p>}
      <button className="button primary" disabled={busy}><MessageSquarePlus size={17} />{busy ? 'Adding…' : 'Add note'}</button>
    </form>
  </>
}

function IncidentQueueRows({ first, filter, selected, mode }: {
  first: IncidentPage; filter: IncidentFilter; selected?: string; mode: 'incidents' | 'notes'
}) {
  const [more, setMore] = useState<IncidentPage>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string>()
  const request = useRef<AbortController | null>(null)
  const seen = useRef(new Set<string>())
  const page = more ?? first
  useEffect(() => () => request.current?.abort(), [])

  async function loadMore(cursor: string) {
    if (request.current) return
    const controller = new AbortController()
    request.current = controller
    setPending(true)
    setError(undefined)
    try {
      const next = await api.incidentPage(filter, cursor, controller.signal)
      if (controller.signal.aborted) return
      if (next.next_cursor === cursor || (next.next_cursor && seen.current.has(next.next_cursor))) {
        throw new Error('Incident pages stopped advancing. Refresh to try again.')
      }
      seen.current.add(cursor)
      setMore(previous => {
        const rows = new Map((previous ?? first).incidents.map(item => [item.id, item]))
        for (const item of next.incidents) rows.set(item.id, item)
        return { incidents: [...rows.values()], next_cursor: next.next_cursor }
      })
    } catch (reason) {
      if (!controller.signal.aborted) setError(message(reason))
    } finally {
      request.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }

  const cursor = page.next_cursor
  return <>
    {page.incidents.length ? <ul className="case-items">{page.incidents.map(item => <li key={item.id}>
      <a href={'#' + mode + '/' + item.id} aria-current={selected === item.id ? 'true' : undefined}>
        <FileSearch size={19} /><span><strong>{item.title}</strong><small>#{shortId(item.id)}</small><Status status={item.status} /></span>
      </a>
    </li>)}</ul> : !first.incomplete && <State title="No incidents match this filter" detail="Choose a different status to see other incidents." />}
    {error && <State kind="error" title="Could not load more incidents" detail={error} />}
    {cursor !== null && <div className="case-action">
      <button className="button secondary" disabled={pending} onClick={() => void loadMore(cursor)}>
        {pending ? 'Loading incidents...' : 'Load more incidents'}
      </button>
    </div>}
  </>
}

function NewIncident({ initialAlert, revision, change }: {
  initialAlert?: string; revision: number; change: () => void
}) {
  const [retry, setRetry] = useState(0)
  const load = useCallback((signal: AbortSignal) => api.alerts(signal, true), [])
  const alerts = useResource(load, undefined, revision + retry)
  return <>
    {alerts.loading && <State kind="loading" title="Loading unassigned alerts" />}
    {alerts.error && <State kind="error" title="Could not load unassigned alerts" detail={alerts.error}>
      <button className="button secondary" onClick={() => setRetry(value => value + 1)}>Retry alerts</button>
    </State>}
    {alerts.value && <IncidentForm unassigned={alerts.value.filter(item => item.incident_id === null)}
      initialAlert={initialAlert} change={change} />}
  </>
}

export function Investigations({ selected, initialAlert, mode, revision, change }: {
  selected?: string; initialAlert?: string; mode: 'incidents' | 'notes'; revision: number; change: () => void
}) {
  const [filter, setFilter] = useState<IncidentFilter>('active')
  const [listRetries, setListRetries] = useState(0)
  const [detailRetries, setDetailRetries] = useState(0)
  const [defaultIncidentId, setDefaultIncidentId] = useState<string>()
  const listVersion = revision + listRetries
  const load = useCallback(async (signal: AbortSignal) => ({
    version: listVersion,
    page: await api.incidentPage(filter, null, signal),
  }), [filter, listVersion])
  const list = useResource(load)
  const firstId = list.value?.page.incidents[0]?.id
  useEffect(() => {
    if (!selected && !defaultIncidentId && firstId) setDefaultIncidentId(firstId)
  }, [selected, defaultIncidentId, firstId])
  const currentId = selected ?? defaultIncidentId ?? firstId
  const directId = currentId === 'new' ? undefined : currentId
  const loadDetail = useCallback((signal: AbortSignal) => api.incident(directId!, signal), [directId])
  const detail = useResource(directId ? loadDetail : null, undefined, revision + detailRetries)
  const incident = detail.value

  return <div className="investigation-layout">
    <section className="panel case-list">
      <div className="panel-heading"><div><h2>Incident queue</h2><p>Most recently updated first</p></div></div>
      <div className="case-action field-stack">
        <label>Incident filter<select value={filter} onChange={event => {
          setDefaultIncidentId(undefined)
          setFilter(event.target.value as IncidentFilter)
        }}>
          <option value="active">Active (Open and Investigating)</option>
          <option value="resolved">Resolved</option>
          <option value="all">All incidents</option>
        </select></label>
        {mode === 'incidents' && <a className="button secondary" href="#incidents/new"><Plus size={17} />New incident</a>}
      </div>
      {list.loading && <State kind="loading" title="Loading incident queue" />}
      {(list.error || list.value?.page.incomplete) && <State kind="error" title="Could not load the complete incident queue" detail={list.error}>
        <button className="button secondary" onClick={() => setListRetries(value => value + 1)}>Retry incident list</button>
      </State>}
      {list.value && <IncidentQueueRows key={filter + ':' + revision + ':' + listRetries} first={list.value.page}
        filter={filter} selected={currentId} mode={mode} />}
    </section>
    <section className="panel">
      <div className="panel-heading">
        <div><h2>{selected === 'new' ? 'New incident' : incident?.title ?? (mode === 'notes' ? 'Investigation notes' : 'Incident details')}</h2>
          {incident && <p>#{shortId(incident.id)} · Updated {dateTime(incident.updated_at)}</p>}</div>
        {incident && <Status status={incident.status} />}
      </div>
      {selected === 'new' && mode === 'incidents' && <NewIncident key={initialAlert} initialAlert={initialAlert} revision={revision} change={change} />}
      {selected !== 'new' && incident && (mode === 'notes'
        ? <NotePanel key={incident.id} incident={incident} change={change} />
        : <>
          <IncidentForm key={incident.id + incident.updated_at} incident={incident} unassigned={[]} change={change} />
          <div className="linked-alerts"><h3><ClipboardList size={18} /> Linked alerts</h3>
            <div>{incident.alert_ids.map(id => <a className="button secondary" key={id} href={'#alerts/' + id}>#{shortId(id)}</a>)}
              <a className="button secondary" href={'#notes/' + incident.id}>View notes</a>
              <button type="button" className="button secondary" onClick={() => downloadIncidentReport(incident)}>
                <Download size={17} />Download incident report
              </button></div>
          </div>
        </>)}
      {selected !== 'new' && detail.error && <State kind="error" title="Could not load incident" detail={detail.error}>
        <button className="button secondary" onClick={() => setDetailRetries(value => value + 1)}>Retry incident</button>
      </State>}
      {selected !== 'new' && detail.loading && <State kind="loading" title="Loading incident details" />}
      {!currentId && list.value && !incident && <State title="Select an incident" detail="Choose an incident from the queue to view its details." />}
    </section>
  </div>
}
