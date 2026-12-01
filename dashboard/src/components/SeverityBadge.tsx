/** Severity is what drives triage order, so it gets the same badge treatment
 *  as status rather than plain text. Scanners disagree on casing and on which
 *  levels they emit. checkov reports none offline: the scanner rates its
 *  rules from corpus/checkov_severity.json and marks the finding as rated by
 *  CascadeSec, which the badge says, so it never passes for checkov's own. A
 *  rule nobody rated arrives as UNKNOWN rather than being hidden, since "we
 *  don't know how bad this is" is itself worth seeing. */

interface SeverityBadgeProps {
  severity?: string
  /** "cascadesec" when the severity is CascadeSec's rating, not the tool's. */
  source?: string
}

const KNOWN = ['critical', 'high', 'medium', 'low', 'unknown'] as const

export const RATED_BY_CASCADESEC =
  "CascadeSec's rating: checkov rates none of its findings, so this rule's severity comes from corpus/checkov_severity.json"

export function SeverityBadge({ severity, source }: SeverityBadgeProps) {
  if (!severity) {
    return <span className="badge badge--sev-unknown">—</span>
  }

  const normalized = severity.toLowerCase()
  const modifier = (KNOWN as readonly string[]).includes(normalized) ? normalized : 'unknown'
  const ours = source === 'cascadesec'

  return (
    <span className={`badge badge--sev-${modifier}`} title={ours ? RATED_BY_CASCADESEC : undefined}>
      {severity}
      {ours && '*'}
    </span>
  )
}
