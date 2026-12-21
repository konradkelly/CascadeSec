import { shortTitle } from '../review/ruleTitle'

/** A rule's name, shortened if it is a paragraph, with the whole of it on hover. */
export function RuleTitle({ title, className }: { title: string; className?: string }) {
  const short = shortTitle(title)
  return (
    <span className={className} title={short.endsWith('…') ? title : undefined}>
      {short}
    </span>
  )
}
