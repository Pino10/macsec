/** A short contract between the Start card and the page: what you supply, what comes back. */
export default function Expectation({ bring, get }: { bring: string; get: string }): React.JSX.Element {
  return (
    <div className="expectation" role="note" aria-label="What you bring and what you get">
      <div>
        <span>YOU BRING</span>
        <p>{bring}</p>
      </div>
      <div>
        <span>YOU GET</span>
        <p>{get}</p>
      </div>
    </div>
  )
}
