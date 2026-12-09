export function DnsEvidence({ queries }: { queries?: readonly string[] }) {
  if (!queries?.length) return null
  return <section className="alert-explanation" aria-label="DNS evidence">
    <h3>DNS evidence</h3>
    <p>Questions observed on the exact connection in this fixture. They are context, not proof of an attack.</p>
    <ul>{queries.map(query => <li key={query}><code>{query}</code></li>)}</ul>
  </section>
}
