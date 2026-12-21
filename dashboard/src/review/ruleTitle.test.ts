import { describe, expect, it } from 'vitest'
import type { Finding } from '../types/finding'
import { namedRule, ruleTitles, shortTitle } from './ruleTitle'

describe('shortTitle', () => {
  it('leaves a name that fits, on one line', () => {
    expect(shortTitle('S3 Bucket Without\n  Versioning ')).toBe('S3 Bucket Without Versioning')
  })

  it('cuts a paragraph at a word', () => {
    // Trivy's AWS-0178 title is one: 311 characters.
    const short = shortTitle('VPC Flow Logs is a feature that enables you to capture information. '.repeat(5))
    expect(short.length).toBeLessThanOrEqual(101)
    expect(short).toMatch(/^VPC Flow Logs .*\w…$/)
    expect('VPC Flow Logs is a feature that enables you to capture information. '.repeat(5)).toContain(short.slice(0, -1) + ' ')
  })
})

describe('ruleTitles and namedRule', () => {
  it('names a rule from any finding that has its title, and falls back to the id', () => {
    const titles = ruleTitles([
      { rule_id: 'a227ec01' },
      { rule_id: 'a227ec01', title: 'S3 Bucket Without Versioning' },
      { rule_id: 'CKV_AWS_24' },
    ] as Finding[])

    expect(namedRule('a227ec01', titles)).toBe('S3 Bucket Without Versioning (a227ec01)')
    expect(namedRule('CKV_AWS_24', titles)).toBe('CKV_AWS_24')
  })
})
