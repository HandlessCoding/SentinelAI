import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { api, sessionExpired, type LocalSession } from './api'
import { message, State } from './shared'

export function LocalSessionGate({ dashboard }: { dashboard: (signOut: (() => void) | undefined, busy: boolean) => ReactNode }) {
  const [session, setSession] = useState<LocalSession>()
  const [statusError, setStatusError] = useState('')
  const [actionError, setActionError] = useState('')
  const [busy, setBusy] = useState(false)
  const [revision, setRevision] = useState(0)
  const actionInFlight = useRef(false)
  const activeCheck = useRef<AbortController>(null)

  useEffect(() => {
    const controller = new AbortController()
    activeCheck.current = controller
    let timer: number | undefined

    async function check() {
      try {
        const next = await api.localSession(controller.signal)
        if (controller.signal.aborted) return
        setSession(next)
        setStatusError('')
        if (next.authenticated) timer = window.setTimeout(check, 25_000)
      } catch (error) {
        if (controller.signal.aborted) return
        setSession(undefined)
        setStatusError(message(error))
      }
    }

    function expire() {
      controller.abort()
      window.clearTimeout(timer)
      setSession({ required: true, authenticated: false })
      setActionError('')
    }

    window.addEventListener(sessionExpired, expire)
    void check()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
      window.removeEventListener(sessionExpired, expire)
    }
  }, [revision])

  async function changeSession(action: () => Promise<LocalSession>) {
    if (actionInFlight.current) return
    actionInFlight.current = true
    activeCheck.current?.abort()
    setBusy(true)
    setActionError('')
    try {
      setSession(await action())
    } catch (error) {
      setActionError(message(error))
    } finally {
      actionInFlight.current = false
      setBusy(false)
      setRevision(value => value + 1)
    }
  }

  if (!session || (session.required && !session.authenticated)) return <main className="session-screen panel">
    <div className="panel-heading"><h1>Sign in</h1></div>
    {statusError ? <State kind="error" title="Could not check sign-in status" detail={statusError}>
      <button className="button secondary" onClick={() => setRevision(value => value + 1)}>Retry</button>
    </State> : !session ? <State kind="loading" title="Checking sign-in status" /> :
      <SignInForm busy={busy} error={actionError} onSignIn={password => { void changeSession(() => api.signIn(password)) }} />}
  </main>

  return <>
    {actionError && <div role="alert" className="panel inline-error">Could not sign out. {actionError}</div>}
    {dashboard(session.required ? () => { void changeSession(api.signOut) } : undefined, busy)}
  </>
}

function SignInForm({ busy, error, onSignIn }: { busy: boolean; error: string; onSignIn: (password: string) => void }) {
  const [password, setPassword] = useState('')
  const input = useRef<HTMLInputElement>(null)
  useEffect(() => { input.current?.focus() }, [])

  function submit(event: FormEvent) {
    event.preventDefault()
    onSignIn(password)
    setPassword('')
  }

  return <form className="field-stack" onSubmit={submit}>
    <label>Password<input ref={input} type="password" autoComplete="current-password" required maxLength={256}
      value={password} onChange={event => setPassword(event.target.value)} /></label>
    {error && <p role="alert" className="inline-error">{error}</p>}
    <button className="button primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
  </form>
}
