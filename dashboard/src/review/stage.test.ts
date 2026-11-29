import { describe, expect, it } from 'vitest'
import type { Finding, ProposedFix } from '../types/finding'
import { STATUS_LABELS, isEdited, statusLabel } from './stage'

function finding(status: Finding['status'], fix?: ProposedFix | null) {
  return { status, proposed_fix: fix }
}

const COMMITTED = { sha: 'c0ffee1234567890c0ffee1234567890c0ffee12', request_id: 'r1', at: '2026-11-29T10:00:00Z' }

describe('statusLabel', () => {
  it('calls an approved fix approved, not resolved', () => {
    // review-api writes `resolved` on approval, before anything is
    // committed; the label must not claim more than that.
    expect(statusLabel(finding('resolved', { diff: 'd' }))).toBe('Approved')
    expect(STATUS_LABELS.resolved).toBe('Approved')
  })

  it('says an approved edit was never re-checked', () => {
    expect(statusLabel(finding('resolved', { diff: 'edited', agent_diff: 'original' }))).toBe(
      'Approved, edited, not re-checked',
    )
  })

  it('names the commit once github-committer records it', () => {
    expect(statusLabel(finding('resolved', { diff: 'd', committed: COMMITTED }))).toBe('Committed in c0ffee1')
    // Committed is the later stage; the edit still shows on the self-check badge.
    expect(statusLabel(finding('resolved', { agent_diff: 'o', committed: COMMITTED }))).toBe('Committed in c0ffee1')
  })

  it('leaves every other status as it was', () => {
    expect(statusLabel(finding('fix-proposed', { diff: 'd' }))).toBe('Fix proposed')
    expect(statusLabel(finding('needs-human-only', { agent_diff: 'o' }))).toBe('Needs human')
    expect(statusLabel(finding('superseded'))).toBe('Superseded')
    // A rejected fix that had been committed is not called committed.
    expect(statusLabel(finding('needs-human-only', { committed: COMMITTED }))).toBe('Needs human')
  })
})

describe('isEdited', () => {
  it('is the agent_diff review-api keeps on the first edit', () => {
    expect(isEdited({ agent_diff: 'original' })).toBe(true)
    expect(isEdited({ agent_diff: null })).toBe(false)
    expect(isEdited({ diff: 'd' })).toBe(false)
    expect(isEdited(undefined)).toBe(false)
  })
})
