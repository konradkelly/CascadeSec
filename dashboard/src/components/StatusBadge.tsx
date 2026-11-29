import { statusLabel } from '../review/stage'
import type { FindingStatus, ProposedFix } from '../types/finding'

interface StatusBadgeProps {
  status: FindingStatus
  /** Optional: with it, an approved fix shows how far it has got
   *  (committed, or edited and not re-checked); without it, the plain
   *  label. */
  proposedFix?: ProposedFix | null
}

export function StatusBadge({ status, proposedFix }: StatusBadgeProps) {
  const committed = status === 'resolved' ? proposedFix?.committed : undefined
  return (
    <span
      className={`badge badge--${status}`}
      title={committed ? `Committed ${committed.sha} on ${new Date(committed.at).toLocaleString()}` : undefined}
    >
      {statusLabel({ status, proposed_fix: proposedFix })}
    </span>
  )
}
