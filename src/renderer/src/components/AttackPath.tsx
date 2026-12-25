import { ArrowRight, Scissors, ShieldCheck, Skull, UserRound } from 'lucide-react'
import type { Chain } from '@shared/types'
import { Sev } from '../ui'

/**
 * An attack path as a picture: who starts it, each weakness they step through, and what they reach.
 * The weakness that is cheapest to fix glows, and everything after it fades, because fixing that one
 * stops the rest.
 */
export default function AttackPath({ chain, onPick }: { chain: Chain; onPick: (findingId: string) => void }): React.JSX.Element {
  const cut = chain.breakAt ? chain.members.findIndex((m) => m.id === chain.breakAt!.id) : -1
  const after = (i: number): boolean => cut >= 0 && i > cut
  return (
    <figure className="ap">
      <ol className="ap-row" aria-label={`Attack path: ${chain.name}`}>
        <li className="ap-node ap-end">
          <UserRound size={20} />
          <strong>An attacker</strong>
          <span>Anyone who can reach it</span>
        </li>
        {chain.members.map((m, i) => (
          <li key={m.id} className="ap-step" data-cut={i === cut} data-after={after(i)}>
            <span className="ap-link" data-after={after(i)} aria-hidden>
              <ArrowRight size={16} />
            </span>
            <button className="ap-node" onClick={() => onPick(m.id)}>
              {i === cut && (
                <em>
                  <Scissors size={12} /> Fix this one
                </em>
              )}
              <Sev s={m.severity} />
              <strong>{m.title}</strong>
            </button>
          </li>
        ))}
        <li className="ap-step" data-after={cut >= 0}>
          <span className="ap-link" data-broken={cut >= 0} aria-hidden>
            {cut >= 0 ? <Scissors size={16} /> : <ArrowRight size={16} />}
          </span>
          <div className="ap-node ap-end ap-goal">
            <Skull size={20} />
            <strong>What they reach</strong>
            <span>{chain.impact ?? chain.story}</span>
          </div>
        </li>
      </ol>
      {chain.breakAt && (
        <figcaption>
          <ShieldCheck size={17} />
          <div>
            <b>One fix breaks this path</b>
            <span>{chain.breakAt.fix}</span>
          </div>
        </figcaption>
      )}
    </figure>
  )
}
