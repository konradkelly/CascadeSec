import type { Finding } from '../types/finding'

const MAX_TITLE = 100

/** A rule's name, cut at a word to fit a heading or a table row. Trivy puts a
 *  whole paragraph in some titles (AWS-0178), so callers show the full text
 *  on hover (components/RuleTitle.tsx). */
export function shortTitle(title: string): string {
  const text = title.replace(/\s+/g, ' ').trim()
  if (text.length <= MAX_TITLE) return text
  const cut = text.slice(0, MAX_TITLE)
  const space = cut.lastIndexOf(' ')
  return `${cut.slice(0, space > 0 ? space : MAX_TITLE).replace(/[.,;:]$/, '')}…`
}

/** Rule id to the scanner's name for it. The commit plan carries rule ids
 *  alone, and a KICS rule id is a UUID; the page's findings have the names. */
export function ruleTitles(findings: Finding[]): Map<string, string> {
  const titles = new Map<string, string>()
  for (const f of findings) {
    if (f.title && !titles.has(f.rule_id)) titles.set(f.rule_id, f.title)
  }
  return titles
}

/** A rule named inside a sentence: "S3 Bucket Without Versioning (a227ec01-…)",
 *  or the id alone when no finding gives its name. */
export function namedRule(ruleId: string, titles: Map<string, string>): string {
  const title = titles.get(ruleId)
  return title ? `${shortTitle(title)} (${ruleId})` : ruleId
}
