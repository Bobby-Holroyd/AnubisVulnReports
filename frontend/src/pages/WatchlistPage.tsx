import { useEffect, useState } from 'react'
import { api } from '../api'
import { formatDate, titleCase } from '../format'
import type { Watchlist } from '../types'

export function WatchlistPage() {
  const [data, setData] = useState<Watchlist | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    api<Watchlist>('/api/threat-watchlist')
      .then((payload) => { if (!cancelled) setData(payload) })
      .catch((err: Error) => { if (!cancelled) setError(err.message) })
    return () => { cancelled = true }
  }, [])

  return (
    <div className="page stack-lg">
      <header className="page-head">
        <div>
          <h1>Anubis Mortgage Threat Watchlist</h1>
          <p className="muted">
            Curated, publicly cited actors and campaigns targeting mortgage brokers and lending.
            A mortgage-broker flag requires a cited mapping here — CISA KEV never sets it alone.
          </p>
        </div>
      </header>

      {error && <div className="alert error" role="alert">{error}</div>}
      {!data && !error && <div className="loading" role="status">Loading watchlist…</div>}

      {data && (
        <>
          <section className="card meta-strip" aria-label="Watchlist provenance">
            <div><span className="kpi-label">Version</span><div className="strong">{data.version || '—'}</div></div>
            <div><span className="kpi-label">Last updated</span><div className="strong">{formatDate(data.updated_at)}</div></div>
            <div><span className="kpi-label">Next review due</span><div className="strong">{formatDate(data.next_review_due)}</div></div>
            <div><span className="kpi-label">Review status</span><div>{data.review_overdue ? <span className="badge band-critical">Overdue — review now</span> : <span className="badge patch-available">Current</span>}</div></div>
            <div><span className="kpi-label">Coverage</span><div className="strong">{data.actor_count} actors · {data.mapping_count} CVE mappings</div></div>
          </section>

          <div className="alert info" role="note">
            <strong>Methodology.</strong> {data.notes.join(' ')}
          </div>

          <div className="stack">
            {data.actors.map((actor) => (
              <article key={actor.key} className="card stack" aria-labelledby={`actor-${actor.key}`}>
                <header className="actor-head">
                  <div>
                    <h2 id={`actor-${actor.key}`}>{actor.name}</h2>
                    <p className="small muted">
                      {titleCase(actor.actor_type)} · confidence {actor.confidence}
                      {actor.aliases.length > 0 && <> · aliases: {actor.aliases.join(', ')}</>}
                    </p>
                  </div>
                  <span className={`badge ${actor.cve_mappings.length ? 'threat' : 'neutral'}`}>
                    {actor.cve_mappings.length ? `${actor.cve_mappings.length} mapped CVE${actor.cve_mappings.length === 1 ? '' : 's'}` : 'No CVE asserted'}
                  </span>
                </header>
                {actor.summary && <p>{actor.summary}</p>}

                <div className="grid-2">
                  <section aria-label={`${actor.name} CVE mappings`}>
                    <h3>CVE mappings</h3>
                    {actor.cve_mappings.length === 0 ? (
                      <p className="small muted">No specific CVE is asserted for this campaign in the current watchlist.</p>
                    ) : (
                      <ul className="citation-list">
                        {actor.cve_mappings.map((mapping) => (
                          <li key={mapping.cve}>
                            <div className="strong">{mapping.cve} <span className="badge neutral">{mapping.confidence}</span></div>
                            <div className="small">{mapping.title}</div>
                            <div className="small muted">
                              <a href={mapping.source_url} target="_blank" rel="noreferrer noopener">{mapping.source_name} ↗</a>
                              {mapping.published_date && <> · published {formatDate(mapping.published_date)}</>}
                              {' '}· retrieved {formatDate(mapping.retrieved_at)}
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>
                  <section aria-label={`${actor.name} targeting evidence`}>
                    <h3>Targeting evidence</h3>
                    <ul className="citation-list">
                      {actor.targeting_evidence.map((ev, idx) => (
                        <li key={idx}>
                          <div className="small strong">{ev.title}</div>
                          {ev.excerpt && <p className="small">{ev.excerpt}</p>}
                          <div className="small muted">
                            <a href={ev.source_url} target="_blank" rel="noreferrer noopener">{ev.source_name} ↗</a>
                            {ev.published_date && <> · published {formatDate(ev.published_date)}</>}
                            {' '}· retrieved {formatDate(ev.retrieved_at)}
                          </div>
                        </li>
                      ))}
                    </ul>
                  </section>
                </div>
              </article>
            ))}
          </div>
        </>
      )}
    </div>
  )
}
