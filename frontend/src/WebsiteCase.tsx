import { useCallback, useState, type FormEvent } from 'react'
import { websiteCasesApi, type CaseImpact, type CaseTemplate, type CaseVerdict, type WebsiteCaseReport } from './api'
import { useResource } from './shared'

const templates = { sign_in: 'Sign-in activity', other: 'Other / Unknown' }
const verdicts = { confirmed_attack: 'Confirmed attack', false_positive: 'False positive', inconclusive: 'Inconclusive' }
const impacts = { confirmed: 'Confirmed', none_observed: 'None observed', unknown: 'Unknown' }

export function WebsiteCase({ workspaceId, alertId }: { workspaceId: string; alertId: string }) {
  const load = useCallback((signal: AbortSignal) => websiteCasesApi.get(workspaceId, alertId, signal),
    [workspaceId, alertId])
  const initial = useResource(load)
  return <section aria-label="Website case and report">
    <h4>Website case and report</h4>
    {initial.loading && <p role="status">Loading case…</p>}
    {initial.error && <p role="alert">{initial.error}</p>}
    {initial.value && <CaseEditor initial={initial.value.report} workspaceId={workspaceId} alertId={alertId} />}
  </section>
}

function CaseEditor({ initial, workspaceId, alertId }: {
  initial: WebsiteCaseReport | null; workspaceId: string; alertId: string
}) {
  const [report, setReport] = useState(initial)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function save(operation: () => Promise<WebsiteCaseReport>) {
    if (busy) return
    setBusy(true)
    setError('')
    try { setReport(await operation()) }
    catch (failure) { setError(failure instanceof Error ? failure.message : 'Could not save the case.') }
    finally { setBusy(false) }
  }
  return <>
    {!report && <OpenForm busy={busy} open={template => {
      void save(() => websiteCasesApi.open(workspaceId, alertId, template))
    }} />}
    {report && <ReportDetails report={report} />}
    {report?.status === 'draft' && <>
      {!report.evidence_attached && <EvidenceApproval busy={busy} preview={report.redacted_preview}
        attach={() => { void save(() => websiteCasesApi.attach(workspaceId, alertId)) }} />}
      <ConfirmForm busy={busy} confirm={(verdict, impact, action) => {
        void save(() => websiteCasesApi.confirm(workspaceId, alertId, verdict, impact, action))
      }} />
    </>}
    {report?.status === 'reviewed' && <button className="button" type="button" disabled={busy}
      onClick={() => { void save(() => websiteCasesApi.close(workspaceId, alertId)) }}>
      Close website case
    </button>}
    {error && <p role="alert">{error}</p>}
  </>
}

function OpenForm({ busy, open }: { busy: boolean; open: (template: CaseTemplate) => void }) {
  const [template, setTemplate] = useState<CaseTemplate>('sign_in')
  return <form onSubmit={event => { event.preventDefault(); open(template) }}>
    <p>No case opened for this alert.</p>
    <label>Report template <select value={template} onChange={event => setTemplate(event.target.value as CaseTemplate)}>
      <option value="sign_in">Sign-in activity</option>
      <option value="other">Other / Unknown</option>
    </select></label>
    <button className="button" type="submit" disabled={busy}>Open website case</button>
  </form>
}

function ReportDetails({ report }: { report: WebsiteCaseReport }) {
  return <>
    <p>Report status: {report.status}</p>
    <p>Template: {templates[report.template]}</p>
    <p>Site: {report.facts.site}</p>
    <p>Window: {report.facts.window_start} to {report.facts.window_end}</p>
    <p>Related events: {report.facts.reported_events} at case opening</p>
    <a href={report.alert_href}>Open linked alert evidence</a>
    <p>Verdict: {report.verdict ? verdicts[report.verdict] : 'Not confirmed'}</p>
    <p>Impact: {report.impact ? impacts[report.impact] : 'Not confirmed'}</p>
    <p>Next action: {report.action ?? 'Not confirmed'}</p>
    {report.evidence_attached && <p>Attached redacted summary: {report.redacted_preview}</p>}
  </>
}

function EvidenceApproval({ busy, preview, attach }: { busy: boolean; preview: string; attach: () => void }) {
  const [approved, setApproved] = useState(false)
  return <form onSubmit={event => { event.preventDefault(); if (approved) attach() }}>
    <p>Redacted preview: {preview}</p>
    <label><input type="checkbox" checked={approved} onChange={event => setApproved(event.target.checked)} />
      Approve this redacted summary</label>
    <button className="button" type="submit" disabled={busy || !approved}>Attach redacted summary</button>
  </form>
}

function ConfirmForm({ busy, confirm }: {
  busy: boolean; confirm: (verdict: CaseVerdict, impact: CaseImpact, action: string) => void
}) {
  const [verdict, setVerdict] = useState<CaseVerdict | ''>('')
  const [impact, setImpact] = useState<CaseImpact | ''>('')
  const [action, setAction] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  function submit(event: FormEvent) {
    event.preventDefault()
    if (verdict && impact && action.trim() && confirmed) confirm(verdict, impact, action)
  }
  return <form onSubmit={submit}>
    <label>Case verdict <select required value={verdict} onChange={event => setVerdict(event.target.value as CaseVerdict)}>
      <option value="">Choose verdict</option>
      {Object.entries(verdicts).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
    </select></label>
    <label>Case impact <select required value={impact} onChange={event => setImpact(event.target.value as CaseImpact)}>
      <option value="">Choose impact</option>
      {Object.entries(impacts).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
    </select></label>
    <label>Proposed next action <input required maxLength={500} value={action}
      onChange={event => setAction(event.target.value)} /></label>
    <label><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)} />
      I reviewed the report and confirm these fields</label>
    <button className="button" type="submit" disabled={busy || !confirmed}>Confirm reviewed report</button>
  </form>
}
