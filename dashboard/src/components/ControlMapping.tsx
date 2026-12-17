import { REASON_DESCRIPTIONS, REASON_LABELS } from '../review/unmapped'
import type { ControlMapping as ControlMappingType, UnmappedReason } from '../types/finding'

interface ControlMappingProps {
  mappings?: ControlMappingType[]
  /** Why there is no control, when mapping-agent recorded one. A finding
   *  keeps it after a fix is drafted for it (C11), so the panel says why
   *  the fix cites nothing. */
  unmappedReason?: UnmappedReason
}

export function ControlMapping({ mappings, unmappedReason }: ControlMappingProps) {
  if (!mappings?.length) {
    if (unmappedReason) {
      return (
        <div>
          <p>No control mapped: {REASON_LABELS[unmappedReason]}.</p>
          <p className="muted">{REASON_DESCRIPTIONS[unmappedReason]}</p>
        </div>
      )
    }
    return <p className="muted">Not yet mapped to a framework control.</p>
  }

  return (
    <ul className="control-list">
      {mappings.map((m) => (
        <li key={`${m.framework}-${m.control_id}`} className="control-item">
          <div className="control-item__header">
            <span className="control-item__framework">{m.framework}</span>
            <code className="control-item__id">{m.control_id}</code>
            {m.title && <span className="control-item__title">{m.title}</span>}
          </div>
          {m.citation_span && (
            <blockquote className="control-item__citation">"{m.citation_span}"</blockquote>
          )}
          {m.rationale && <p className="control-item__rationale">{m.rationale}</p>}
        </li>
      ))}
    </ul>
  )
}
