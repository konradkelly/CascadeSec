import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ApiClientError, listFindings } from '../api/client'
import { CommitPanel } from '../components/CommitPanel'
import { FindingsTable } from '../components/FindingsTable'
import { FixGroups } from '../components/FixGroups'
import { UnmappedFindings } from '../components/UnmappedFindings'
import { DRAFTED_STATUSES } from '../review/fixGroups'
import { ruleTitles } from '../review/ruleTitle'
import { STATUS_LABELS } from '../review/stage'
import { isUnmapped, mappedShare } from '../review/unmapped'
import type { Finding, FindingStatus } from '../types/finding'

export function PrFindingsPage() {
  const { prId } = useParams<{ prId: string }>()
  const [findings, setFindings] = useState<Finding[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState<FindingStatus | 'all'>('all')
  // 'by-rule' collapses the same fix drafted across many files into one
  // decision (docs/multi-iac-spec.md §5; keyed on the rule since phase 2
  // step 5). Offered only once there is something to collapse.
  const [view, setView] = useState<'by-finding' | 'by-rule'>('by-finding')

  const load = useCallback(async () => {
    if (!prId) return
    setLoading(true)
    setError(null)
    try {
      const data = await listFindings(prId)
      setFindings(data.findings)
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'Failed to load findings')
    } finally {
      setLoading(false)
    }
  }, [prId])

  useEffect(() => {
    load()
  }, [load])

  if (!prId) {
    return <p className="alert alert--error">Missing PR ID.</p>
  }

  // Raw findings have no control and no fix yet, so they are not in the
  // review table or the status cards; UnmappedFindings shows them below,
  // grouped by why. One that gets a fix (C11) leaves raw and joins the table.
  const reviewable = findings.filter((f) => !isUnmapped(f))
  const share = mappedShare(findings)
  const titles = ruleTitles(findings)

  const statusCounts = reviewable.reduce(
    (acc, f) => {
      acc[f.status] = (acc[f.status] ?? 0) + 1
      return acc
    },
    {} as Record<string, number>,
  )

  return (
    <div className="page pr-page">
      <nav className="breadcrumb">
        <Link to="/">Home</Link>
        <span aria-hidden="true"> / </span>
        <span>{prId}</span>
      </nav>

      <div className="page-header">
        <div>
          <h1>PR: {prId}</h1>
          <p className="muted">
            {findings.length} finding{findings.length === 1 ? '' : 's'}
            {share !== null && (
              <>
                {' '}
                · {reviewable.length} mapped to a control ({Math.round(share * 100)}%)
              </>
            )}
          </p>
        </div>
        <button type="button" className="btn btn--secondary" onClick={load} disabled={loading}>
          Refresh
        </button>
      </div>

      {/* GitHub PRs only: a manual run's pr_id has no branch to commit to.
          Outside the loading block, so reloading the findings after a
          commit does not unmount the request it is polling. */}
      {prId.startsWith('gh-') && <CommitPanel prId={prId} onCommitted={load} titles={titles} />}

      {loading && <p className="muted">Loading findings…</p>}
      {error && <p className="alert alert--error">{error}</p>}

      {!loading && !error && (
        <>
          <div className="summary-cards">
            {(['fix-proposed', 'needs-human-only', 'not-drafted', 'mapped', 'resolved'] as const).map(
              (status) =>
                statusCounts[status] ? (
                  <button
                    key={status}
                    type="button"
                    className={`summary-card summary-card--${status}${statusFilter === status ? ' summary-card--active' : ''}`}
                    onClick={() => setStatusFilter(statusFilter === status ? 'all' : status)}
                  >
                    <span className="summary-card__count">{statusCounts[status]}</span>
                    <span className="summary-card__label">{STATUS_LABELS[status]}</span>
                  </button>
                ) : null,
            )}
          </div>

          {findings.some((f) => DRAFTED_STATUSES.has(f.status)) && (
            <div className="view-toggle" role="group" aria-label="View">
              <button
                type="button"
                className={`btn btn--small${view === 'by-finding' ? ' btn--primary' : ' btn--secondary'}`}
                aria-pressed={view === 'by-finding'}
                onClick={() => setView('by-finding')}
              >
                By finding
              </button>
              <button
                type="button"
                className={`btn btn--small${view === 'by-rule' ? ' btn--primary' : ' btn--secondary'}`}
                aria-pressed={view === 'by-rule'}
                onClick={() => setView('by-rule')}
              >
                By rule
              </button>
            </div>
          )}

          {view === 'by-rule' ? (
            <FixGroups prId={prId} findings={findings} onReviewed={load} />
          ) : (
            <FindingsTable
              prId={prId}
              findings={reviewable}
              statusFilter={statusFilter}
              onStatusFilterChange={setStatusFilter}
            />
          )}

          <UnmappedFindings prId={prId} findings={findings} />
        </>
      )}
    </div>
  )
}
