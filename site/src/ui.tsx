import type { ReactNode } from 'react'

const RATIO = 561.56 / 123

export function Wordmark({
  dark = false,
  height = 23,
  className = '',
}: {
  dark?: boolean
  height?: number
  className?: string
}) {
  return (
    <img
      src={dark ? '/logo-veilmcp-black.svg' : '/logo-veilmcp.svg'}
      alt="Veilmcp"
      width={Math.round(height * RATIO)}
      height={height}
      className={`block w-auto max-w-full shrink-0 ${className}`}
      style={className ? undefined : { height }}
    />
  )
}

export function Label({ n, children, dark = true }: { n: string; children: ReactNode; dark?: boolean }) {
  return (
    <p className={`font-mono text-[12px] uppercase tracking-[0.08em] ${dark ? 'text-mute' : 'text-neutral-500'}`}>
      [ {n} ] <span className={dark ? 'text-veil' : 'text-neutral-800'}>{children}</span>
    </p>
  )
}
