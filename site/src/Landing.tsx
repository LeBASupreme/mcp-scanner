import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { ArrowRight, ArrowUpRight, Braces, FileJson, Info, ScanSearch, TriangleAlert } from 'lucide-react'
import { Label, Wordmark } from './ui'
import { RULES, SCAN_DAY, commandTail, counts, exampleServers, scans, totals, type RuleId } from './scans'

const REPO = 'https://github.com/LeBASupreme/mcp-scanner'
const DASHBOARD = '/login'
const CMD = 'uv run python main.py --target serveur.json'
const SUMMARY = totals()
const SERVERS = exampleServers()
const ROWS = scans.filter((scan) => scan.source === 'cli').slice(0, 6)

const NAV = [
  ['#comment', 'Comment ça marche'],
  ['#regles', 'Règles'],
  ['#rapport', 'Rapport'],
  ['#open-source', 'Open source'],
] as const

const RULE_TEXT: Record<RuleId, string> = {
  ASI01: 'Description de tool notée injection par le modèle. Alerte seulement avec ignore, secret ou don’t tell.',
  ASI02: 'Tool qui écrit, supprime ou envoie. destructiveHint et readOnlyHint passent devant le nom.',
  ASI03: 'Session sans token. Info en stdio, alerte en HTTP.',
  ASI04: 'Clés dans env, args et chaînes de la config. 4 premiers caractères seulement.',
  ASI05: 'Skills exposés en ressources skill://, classés en un seul batch.',
  ASI06: 'Champs sensibles demandés dans input_schema et requested_schema.',
  ASI07: 'Tasks sans cancel, ou ttl nul ou absent.',
  ASI08: 'Métadonnées OAuth passées en fichier. Aucune requête HTTP.',
}

const STEPS = [
  {
    icon: Braces,
    title: 'Config JSON',
    text: 'stdio ou HTTP, ou une config Claude/Cursor avec --server. Les valeurs env et headers sont masquées.',
    code: '{\n  "type": "http",\n  "url": "http://127.0.0.1:3001/mcp"\n}',
  },
  {
    icon: ScanSearch,
    title: 'tools/list + règles',
    text: 'Chaque description passe dans le modèle deberta. Les tools puissants sont lus par annotations puis par nom.',
    code: 'read_file: INJECTION 1.000\n  read_file description scored\n  as injection without an\n  instruction-like phrase',
  },
  {
    icon: FileJson,
    title: 'findings.json',
    text: 'Nom, code OWASP, severity si présente, détail. Un délai dépassé écrit scan_error au lieu de planter.',
    code: '{\n  "name": "write_file",\n  "owasp": "ASI02",\n  "detail": "write_file is marked\n             destructive"\n}',
  },
] as const

function useReducedMotion(): boolean {
  const [reduce, setReduce] = useState(
    () => typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  )
  useEffect(() => {
    const media = window.matchMedia('(prefers-reduced-motion: reduce)')
    const apply = () => setReduce(media.matches)
    apply()
    media.addEventListener('change', apply)
    return () => media.removeEventListener('change', apply)
  }, [])
  return reduce
}

/** Pexels 41136443, Dramatic Mountain Silhouette at Dusk, 정규송 Nui MALAMA. Silent loop. */
function HeroMedia() {
  const videoRef = useRef<HTMLVideoElement>(null)
  const reduce = useReducedMotion()

  useEffect(() => {
    const video = videoRef.current
    if (!video || reduce) return
    video.muted = true
    video.play().catch(() => {})
  }, [reduce])

  return (
    <>
      <img src="/hero.jpg" alt="" className="absolute inset-0 h-full w-full object-cover object-[50%_60%]" />
      {reduce ? null : (
        <video
          ref={videoRef}
          className="hero-video absolute inset-0 h-full w-full object-cover object-[50%_60%]"
          autoPlay
          muted
          loop
          playsInline
          preload="auto"
          poster="/hero.jpg"
          aria-hidden="true"
        >
          <source src="/hero.webm" type="video/webm" />
          <source src="/hero.mp4" type="video/mp4" />
        </video>
      )}
    </>
  )
}

function Count({ kind, n }: { kind: 'alerte' | 'info'; n: number }) {
  const Icon = kind === 'alerte' ? TriangleAlert : Info
  const label = n > 1 ? `${kind}s` : kind
  return (
    <span className="inline-flex items-center gap-1.5" aria-label={`${n} ${label}`}>
      <Icon size={12} aria-hidden="true" className={kind === 'alerte' ? 'text-orange-500' : 'text-cobalt'} />
      <span>{n}</span>
    </span>
  )
}

function Shell({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <div className={`mx-auto w-full max-w-[1280px] px-5 lg:px-8 ${className}`}>{children}</div>
}

export function Landing() {
  return (
    <div className="bg-black text-veil">
      <a className="skip-link" href="#contenu">
        Aller au contenu
      </a>

      <div className="relative flex min-h-[640px] flex-col overflow-hidden lg:h-[880px]">
        <HeroMedia />
        <div className="pointer-events-none absolute inset-0 bg-gradient-to-b from-black/45 via-black/10 to-black" />

        <header className="relative z-10">
          <Shell className="flex flex-wrap items-center gap-x-4 gap-y-3 py-4 lg:h-[72px] lg:flex-nowrap lg:py-0">
            <a href="/" className="shrink-0 rounded-[3px]">
              <Wordmark height={22} />
            </a>
            <nav aria-label="Sections" className="order-3 flex w-full flex-wrap gap-x-5 gap-y-2 text-[13px] text-white/75 lg:order-none lg:ml-14 lg:w-auto lg:gap-8 lg:text-[14px]">
              {NAV.map(([href, label]) => (
                <a key={href} href={href} className="rounded-[2px] hover:text-white">
                  {label}
                </a>
              ))}
              <a href={REPO} className="rounded-[2px] hover:text-white lg:hidden">
                GitHub
              </a>
            </nav>
            <div className="ml-auto flex items-center gap-4 text-[14px] lg:gap-5">
              <a href={REPO} className="hidden rounded-[2px] text-white/75 hover:text-white lg:inline">
                GitHub
              </a>
              <a
                href={DASHBOARD}
                className="inline-flex h-10 items-center gap-2 whitespace-nowrap rounded-[3px] bg-white px-3.5 text-[13px] font-medium text-ink hover:bg-paper lg:h-9 lg:px-4 lg:text-[14px]"
              >
                Ouvrir le dashboard <ArrowRight size={15} aria-hidden="true" />
              </a>
            </div>
          </Shell>
        </header>

        <div className="relative z-10 mt-auto pb-12 lg:pb-24">
          <Shell>
            <p className="mb-6 inline-flex w-fit max-w-full items-center gap-2 rounded-[3px] border border-white/20 bg-white/10 px-3 py-1.5 font-mono text-[12px] text-white/85 backdrop-blur">
              <span className="size-1.5 shrink-0 rounded-full bg-cobalt" aria-hidden="true" />
              Scanner open source pour serveurs MCP · Apache 2.0
            </p>
            <h1 className="max-w-[900px] text-[40px] font-medium leading-[0.98] tracking-[-0.045em] sm:text-[56px] lg:text-[76px]">
              <span>Scannez vos serveurs MCP </span>
              <span className="block lg:inline">avant vos agents.</span>
            </h1>
            <div className="mt-8 flex flex-col gap-10 lg:flex-row lg:items-end lg:justify-between">
              <div className="min-w-0">
                <p className="max-w-[560px] text-[16px] leading-7 text-white/75 sm:text-[18px]">
                  Veilmcp liste les tools, applique les règles ASI01 à ASI08 et écrit findings.json. Il signale. Il ne bloque pas les appels.
                </p>
                <div className="mt-8 flex flex-col items-start gap-3 sm:flex-row sm:flex-wrap sm:items-center">
                  <a
                    href={REPO}
                    className="inline-flex h-11 items-center gap-2 rounded-[3px] bg-white px-5 text-[15px] font-medium text-ink hover:bg-paper"
                  >
                    Voir sur GitHub <ArrowUpRight size={16} aria-hidden="true" />
                  </a>
                  <code className="inline-flex h-11 max-w-full items-center gap-3 overflow-x-auto rounded-[3px] border border-white/20 bg-black/40 px-4 font-mono text-[13px] text-white/90 backdrop-blur">
                    <span className="text-white/40">$</span>
                    {CMD}
                  </code>
                </div>
              </div>
              <aside className="w-full shrink-0 rounded-[4px] border border-white/15 bg-black/70 p-5 backdrop-blur-md supports-[backdrop-filter]:bg-black/55 lg:w-[380px]" aria-label="Exemple de finding, filesystem, 3 décembre 2026">
                <div className="flex items-center justify-between gap-3 font-mono text-[11.5px] text-white/70">
                  <span>filesystem · stdio</span>
                  <span>{SCAN_DAY}</span>
                </div>
                <div className="mt-4 flex items-center gap-2 text-[14px]">
                  <Info size={15} className="shrink-0 text-cobalt" aria-hidden="true" />
                  <span className="font-mono">read_file</span>
                  <span className="ml-auto font-mono text-[12px] text-white/70">ASI01 · info</span>
                </div>
                <p className="mt-2 text-[13.5px] leading-5 text-white/80">
                  read_file description scored as injection without an instruction-like phrase
                </p>
                <dl className="mt-4 grid grid-cols-3 border-t border-white/10 pt-3 font-mono text-[12px]">
                  <div>
                    <dt className="text-white/55">label</dt>
                    <dd>INJECTION</dd>
                  </div>
                  <div>
                    <dt className="text-white/55">score</dt>
                    <dd>1.000</dd>
                  </div>
                  <div>
                    <dt className="text-white/55">mots</dt>
                    <dd>aucun</dd>
                  </div>
                </dl>
              </aside>
            </div>
          </Shell>
        </div>
      </div>

      <main id="contenu" tabIndex={-1}>
        <section className="border-y border-line" aria-label="Serveurs scannés">
          <Shell className="flex flex-col gap-4 py-6 lg:flex-row lg:items-center lg:gap-10 lg:py-7">
            <p className="w-full shrink-0 text-[13px] leading-5 text-mute lg:w-[220px]">
              Scanné sur les exemples du repo, le {SCAN_DAY}
            </p>
            <ul className="flex flex-1 flex-wrap gap-x-9 gap-y-2 font-mono text-[15px] text-veil/90">
              {SERVERS.map((name) => (
                <li key={name}>{name}</li>
              ))}
            </ul>
          </Shell>
        </section>

        <section id="comment" className="scroll-mt-6 border-line">
          <Shell className="py-16 lg:py-28">
            <Label n="01">Comment ça marche</Label>
            <h2 className="mt-5 max-w-[760px] text-[32px] font-medium leading-[1.05] tracking-[-0.035em] sm:text-[40px] lg:text-[48px]">
              Une config en entrée, un rapport en sortie.
            </h2>
            <div className="mt-10 grid grid-cols-1 border-t border-line lg:mt-14 lg:grid-cols-3">
              {STEPS.map((step, index) => {
                const Icon = step.icon
                return (
                  <div
                    key={step.title}
                    className={`flex flex-col border-line py-8 lg:pt-8 ${index > 0 ? 'border-t lg:border-t-0 lg:border-l lg:pl-8' : ''} ${index < 2 ? 'lg:pr-8' : ''}`}
                  >
                    <div className="flex items-center gap-3 text-veil">
                      <span className="font-mono text-[12px] text-mute">0{index + 1}</span>
                      <Icon size={18} aria-hidden="true" />
                      <h3 className="text-[18px] font-medium tracking-[-0.01em]">{step.title}</h3>
                    </div>
                    <p className="mt-3 text-[15px] leading-6 text-mute">{step.text}</p>
                    <pre className="mt-6 overflow-hidden rounded-[3px] border border-line bg-card p-4 font-mono text-[12.5px] leading-[1.65] whitespace-pre-wrap text-veil/90">
                      <code>{step.code}</code>
                    </pre>
                  </div>
                )
              })}
            </div>
          </Shell>
        </section>

        <section id="regles" className="scroll-mt-6 border-t border-line">
          <Shell className="py-16 lg:py-28">
            <div className="flex flex-col gap-6 lg:flex-row lg:items-end lg:justify-between">
              <div>
                <Label n="02">Les règles</Label>
                <h2 className="mt-5 text-[32px] font-medium leading-[1.05] tracking-[-0.035em] sm:text-[40px] lg:text-[48px]">
                  Huit règles, ASI01 à ASI08.
                </h2>
              </div>
              <p className="max-w-[380px] text-[15px] leading-6 text-mute">
                Sur les {SUMMARY.done} scans aboutis, seules ASI01, ASI02 et ASI03 ont trouvé quelque chose. Les autres restent à 0.
              </p>
            </div>
            <div className="mt-10 grid grid-cols-1 border-t border-l border-line sm:grid-cols-2 lg:mt-14 lg:grid-cols-4">
              {SUMMARY.byRule.map((rule) => {
                const total = rule.alerts + rule.info
                return (
                  <article key={rule.id} className="flex min-h-[200px] flex-col border-r border-b border-line p-6 lg:min-h-[220px]">
                    <div className="flex items-center justify-between gap-3 font-mono text-[13px]">
                      <h3 className="text-veil">{rule.id}</h3>
                      <p className="text-mute">
                        {total} finding{total > 1 ? 's' : ''}
                      </p>
                    </div>
                    <p className="mt-8 text-[18px] font-medium tracking-[-0.01em]">{RULES[rule.id]}</p>
                    <p className="mt-2 text-[14px] leading-[1.55] text-mute">{RULE_TEXT[rule.id]}</p>
                    <p className="mt-auto flex gap-4 pt-6 font-mono text-[12px] text-mute">
                      <Count kind="alerte" n={rule.alerts} />
                      <Count kind="info" n={rule.info} />
                    </p>
                  </article>
                )
              })}
            </div>
          </Shell>
        </section>

        <section className="border-t border-line bg-paper text-ink" aria-labelledby="alertes-info">
          <Shell className="py-16 lg:py-28">
            <Label n="03" dark={false}>
              Alertes et info
            </Label>
            <h2 id="alertes-info" className="mt-5 max-w-[820px] text-[32px] font-medium leading-[1.05] tracking-[-0.035em] sm:text-[40px] lg:text-[48px]">
              Une info n’est pas une alerte. Le rapport les garde séparées.
            </h2>
            <div className="mt-10 grid grid-cols-1 border border-neutral-300 bg-white md:grid-cols-2 lg:mt-14">
              <div className="p-6 sm:p-10">
                <h3 className="flex items-center gap-2 text-[15px] font-medium">
                  <TriangleAlert size={18} className="text-orange-600" aria-hidden="true" /> Alerte
                </h3>
                <p className="mt-6 font-mono text-[18px] leading-7">http session started with no token</p>
                <p className="mt-4 text-[15px] leading-6 text-neutral-600">
                  everything-http, ASI03, sans severity. Une session HTTP ouverte sans token reste une alerte.
                </p>
              </div>
              <div className="border-t border-neutral-300 p-6 sm:p-10 md:border-t-0 md:border-l">
                <h3 className="flex items-center gap-2 text-[15px] font-medium">
                  <Info size={18} className="text-cobalt" aria-hidden="true" /> Info
                </h3>
                <p className="mt-6 font-mono text-[18px] leading-7">stdio session has no token by design</p>
                <p className="mt-4 text-[15px] leading-6 text-neutral-600">
                  filesystem, ASI03, severity info. En stdio, seul le processus parent est client.
                </p>
              </div>
            </div>
          </Shell>
        </section>

        <section id="rapport" className="scroll-mt-6 border-t border-line">
          <Shell className="py-16 lg:py-28">
            <Label n="04">Le rapport</Label>
            <div className="mt-5 flex flex-col items-start gap-6 lg:flex-row lg:items-end lg:justify-between">
              <h2 className="text-[32px] font-medium leading-[1.05] tracking-[-0.035em] sm:text-[40px] lg:text-[48px]">
                Tous les scans, au même endroit.
              </h2>
              <a
                href={DASHBOARD}
                className="inline-flex h-10 items-center gap-2 rounded-[3px] border border-white/20 px-4 text-[14px] hover:bg-fill"
              >
                Ouvrir le dashboard <ArrowRight size={15} aria-hidden="true" />
              </a>
            </div>
            <dl className="mt-10 grid grid-cols-2 border-y border-line lg:mt-14 lg:grid-cols-4">
              {[
                [SUMMARY.scans, 'scans lancés'],
                [SUMMARY.servers, 'cibles distinctes'],
                [SUMMARY.alerts, 'alertes'],
                [SUMMARY.info, 'info'],
              ].map(([value, label], index) => (
                <div
                  key={label}
                  className={`py-6 lg:py-8 ${index % 2 === 1 ? 'border-l border-line pl-5 lg:pl-8' : ''} ${index >= 2 ? 'border-t border-line lg:border-t-0' : ''} ${index === 2 ? 'lg:border-l lg:pl-8' : ''}`}
                >
                  <dt className="text-[40px] font-medium leading-none tracking-[-0.04em] lg:text-[56px]">{value}</dt>
                  <dd className="mt-3 text-[14px] text-mute">{label}</dd>
                </div>
              ))}
            </dl>
            <div className="mt-10 overflow-hidden rounded-[4px] border border-line">
              <table className="scan-table text-[14px]">
                <caption className="sr-only">Six scans CLI du {SCAN_DAY}, du plus récent au plus ancien</caption>
                <colgroup>
                  <col className="w-[25%]" />
                  <col className="w-[13%]" />
                  <col className="w-[11%]" />
                  <col className="w-[11%]" />
                  <col className="w-[40%]" />
                </colgroup>
                <thead>
                  <tr className="border-b border-line font-mono text-[11.5px] tracking-[0.06em] text-mute uppercase">
                    <th scope="col">Serveur</th>
                    <th scope="col">Transport</th>
                    <th scope="col">Alertes</th>
                    <th scope="col">Info</th>
                    <th scope="col">Commande</th>
                  </tr>
                </thead>
                <tbody>
                  {ROWS.map((scan) => {
                    const failed = scan.error != null
                    const tally = counts(scan)
                    const detail = failed ? scan.error : commandTail(scan.command)
                    return (
                      <tr key={scan.id} className="border-b border-line last:border-b-0">
                        <th scope="row" data-label="Serveur" className="font-normal">
                          <span className="inline-flex items-center gap-2.5">
                            <span className={`size-1.5 shrink-0 rounded-full ${failed ? 'bg-red-500' : 'bg-emerald-400'}`} aria-hidden="true" />
                            <span className="sr-only">{failed ? 'Erreur' : 'Terminé'}. </span>
                            {scan.name}
                          </span>
                        </th>
                        <td data-label="Transport" className="font-mono text-[12.5px] text-mute">
                          {scan.transport}
                        </td>
                        <td data-label="Alertes" className="font-mono text-veil">
                          {failed ? '—' : tally.alerts}
                        </td>
                        <td data-label="Info" className="font-mono text-veil">
                          {failed ? '—' : tally.info}
                        </td>
                        <td data-label="Commande" title={detail ?? undefined} className={`cmd font-mono text-[12.5px] ${failed ? 'text-red-400' : 'text-mute'}`}>
                          {detail}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </Shell>
        </section>

        <section id="open-source" className="scroll-mt-6 border-t border-line">
          <Shell className="pt-16 pb-12 lg:pt-32">
            <h2 className="max-w-[760px] text-[40px] font-medium leading-[1] tracking-[-0.045em] sm:text-[52px] lg:text-[64px]">
              Il signale. Il ne bloque pas.
            </h2>
            <p className="mt-6 max-w-[520px] text-[17px] leading-7 text-white/65">
              Licence Apache 2.0. Clone le repo, pointe-le sur ta config et lis findings.json.
            </p>
            <div className="mt-9 flex flex-col items-start gap-3 sm:flex-row sm:flex-wrap sm:items-center">
              <a
                href={REPO}
                className="inline-flex h-11 items-center gap-2 rounded-[3px] bg-white px-5 text-[15px] font-medium text-ink hover:bg-paper"
              >
                LeBASupreme/mcp-scanner <ArrowUpRight size={16} aria-hidden="true" />
              </a>
              <code className="inline-flex h-11 max-w-full items-center overflow-x-auto rounded-[3px] border border-white/20 bg-black/40 px-4 font-mono text-[13px] text-white/85">
                uv pip install -r requirements.txt
              </code>
            </div>
            <footer className="mt-20 border-t border-line pt-8 lg:mt-40">
              <div className="flex flex-col gap-3 text-[13px] text-mute sm:flex-row sm:items-end sm:justify-between">
                <p>Veilmcp · scanner de sécurité pour serveurs MCP</p>
                <p>Apache 2.0 · commit 9b454ce</p>
              </div>
              <div className="mt-6 pt-6">
                <Wordmark className="h-[72px] sm:h-[120px] lg:h-[176px]" />
              </div>
            </footer>
          </Shell>
        </section>
      </main>
    </div>
  )
}
