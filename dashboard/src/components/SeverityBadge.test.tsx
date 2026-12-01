import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { RATED_BY_CASCADESEC, SeverityBadge } from './SeverityBadge'

describe('SeverityBadge', () => {
  it("marks CascadeSec's rating as ours, not the tool's", () => {
    render(<SeverityBadge severity="HIGH" source="cascadesec" />)
    const badge = screen.getByText(/HIGH/)

    expect(badge).toHaveTextContent('HIGH*')
    expect(badge).toHaveAttribute('title', RATED_BY_CASCADESEC)
  })

  it("shows a tool's own rating plainly", () => {
    render(<SeverityBadge severity="HIGH" />)
    const badge = screen.getByText('HIGH')

    expect(badge).not.toHaveAttribute('title')
    expect(badge).toHaveClass('badge--sev-high')
  })
})
