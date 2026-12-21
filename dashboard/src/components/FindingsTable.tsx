import { Link } from 'react-router-dom'
import { cdkSource } from '../review/cdk'
import { STATUS_LABELS } from '../review/stage'
import type { Finding, FindingStatus } from '../types/finding'
import { RuleTitle } from './RuleTitle'
import { SelfCheckBadge } from './SelfCheckBadge'
import { SeverityBadge } from './SeverityBadge'
import { StatusBadge } from './StatusBadge'

// Worst first: a scan can return dozens of findings, and the CRITICAL one is
// the whole point of looking. Unrecognised or absent severities sort last
// rather than being dropped.
const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  unknown: 4,
}

function severityRank(finding: Finding): number {
  return SEVERITY_RANK[finding.severity?.toLowerCase() ?? ''] ?? 5
}

// No 'raw': the page shows raw findings in UnmappedFindings. A finding
// drafted with no control (C11) is here once it has a fix, under its status.
const ALL_STATUSES: FindingStatus[] = [
  'mapped',
  'fix-proposed',
  'needs-human-only',
  'superseded',
  'not-drafted',
  'resolved',
]

interface FindingsTableProps {
  prId: string
  findings: Finding[]
  statusFilter: FindingStatus | 'all'
  onStatusFilterChange: (status: FindingStatus | 'all') => void
}

function formatLocation(finding: Finding): string {
  // A synthesized template's lines mean nothing to its author; the source
  // line does.
  const source = cdkSource(finding)
  if (source) return source
  const [start, end] = finding.line_range ?? [null, null]
  if (start != null && end != null && start !== end) {
    return `${finding.file}:${start}-${end}`
  }
  if (start != null) {
    return `${finding.file}:${start}`
  }
  return finding.file
}

export function FindingsTable({
  prId,
  findings,
  statusFilter,
  onStatusFilterChange,
}: FindingsTableProps) {
  const filtered = (
    statusFilter === 'all' ? findings : findings.filter((f) => f.status === statusFilter)
  )
    .slice()
    .sort((a, b) => severityRank(a) - severityRank(b) || a.rule_id.localeCompare(b.rule_id))

  return (
    <div className="findings-table-wrap">
      <div className="filter-bar">
        <label htmlFor="status-filter">Filter by status</label>
        <select
          id="status-filter"
          value={statusFilter}
          onChange={(e) => onStatusFilterChange(e.target.value as FindingStatus | 'all')}
        >
          <option value="all">All ({findings.length})</option>
          {ALL_STATUSES.map((s) => {
            const count = findings.filter((f) => f.status === s).length
            return (
              <option key={s} value={s} disabled={count === 0}>
                {STATUS_LABELS[s]} ({count})
              </option>
            )
          })}
        </select>
      </div>

      {filtered.length === 0 ? (
        <p className="muted empty-state">No findings match this filter.</p>
      ) : (
        <table className="findings-table">
          <thead>
            <tr>
              <th>Status</th>
              <th>Rule</th>
              <th>Location</th>
              <th>Severity</th>
              <th>Self-check</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((finding) => (
              <tr key={finding.finding_id}>
                <td>
                  <StatusBadge status={finding.status} proposedFix={finding.proposed_fix} />
                </td>
                <td>
                  <Link
                    to={`/prs/${encodeURIComponent(prId)}/findings/${encodeURIComponent(finding.finding_id)}`}
                    className="finding-link"
                  >
                    <span className="finding-link__source">{finding.source}</span>
                    <code className="finding-link__rule">{finding.rule_id}</code>
                    {finding.title && <RuleTitle title={finding.title} className="finding-link__title" />}
                  </Link>
                </td>
                <td>
                  <code>{formatLocation(finding)}</code>
                </td>
                <td>
                  <SeverityBadge severity={finding.severity} source={finding.severity_source} />
                </td>
                <td>
                  <SelfCheckBadge proposedFix={finding.proposed_fix} targetType={finding.target_type} />
                  {finding.no_longer_detected && (
                    <span
                      className="badge badge--muted"
                      title={`Not reported by a scan since ${finding.no_longer_detected}. The scanner cannot tell a fix that landed from code that went away or a rule that stopped matching.`}
                    >
                      No longer detected
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
