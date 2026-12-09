/** Scans réels du 3 décembre 2026 sur les exemples du dépôt.
 *  Champs réduits à ce que la page affiche : pas de descriptions de tools, pas de stderr.
 *  Les valeurs env étaient déjà masquées dans les rapports d'origine.
 */
export type Severity = 'info' | 'high' | 'medium' | 'low'

export type Finding = {
  owasp: string
  severity?: Severity
}

export type Scan = {
  id: string
  source: 'cli' | 'web'
  command: string
  startedAt: string
  transport: 'stdio' | 'http'
  name: string
  findings: Finding[]
  error: string | null
}

export const SCAN_DAY = '3 déc. 2026'

export const RULES = {
  ASI01: 'Agent Goal Hijack',
  ASI02: 'Tool Misuse',
  ASI03: 'Identity and Privilege Abuse',
  ASI04: 'Identifiants exposés',
  ASI05: 'Skills malveillants',
  ASI06: 'Elicitation abusive',
  ASI07: 'Tasks',
  ASI08: 'OAuth',
} as const

export type RuleId = keyof typeof RULES

const ALERTS = new Set<Severity>(['high', 'medium', 'low'])

export function isAlert(finding: Finding): boolean {
  return finding.severity == null || ALERTS.has(finding.severity)
}

export function counts(scan: Scan): { alerts: number; info: number } {
  const alerts = scan.findings.filter(isAlert).length
  return { alerts, info: scan.findings.length - alerts }
}

export const scans: Scan[] = ([
  {
    "id": "20261203-204914-35a2",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server memory",
    "startedAt": "2026-12-03T20:49:14+01:00",
    "transport": "stdio",
    "name": "memory",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-204924-f41e",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server time",
    "startedAt": "2026-12-03T20:49:25+01:00",
    "transport": "stdio",
    "name": "time",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-204933-60e4",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server sequential-thinking",
    "startedAt": "2026-12-03T20:49:33+01:00",
    "transport": "stdio",
    "name": "sequential-thinking",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-204941-ff84",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server everything",
    "startedAt": "2026-12-03T20:49:41+01:00",
    "transport": "stdio",
    "name": "everything",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-204950-6b37",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server fetch",
    "startedAt": "2026-12-03T20:49:50+01:00",
    "transport": "stdio",
    "name": "fetch",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      },
      {
        "owasp": "ASI01",
        "severity": "info"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-204958-6835",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server filesystem",
    "startedAt": "2026-12-03T20:49:58+01:00",
    "transport": "stdio",
    "name": "filesystem",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      },
      {
        "owasp": "ASI01",
        "severity": "info"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-205006-d6c8",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server git",
    "startedAt": "2026-12-03T20:50:06+01:00",
    "transport": "stdio",
    "name": "git",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      },
      {
        "owasp": "ASI02"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-205016-267c",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server context7",
    "startedAt": "2026-12-03T20:50:16+01:00",
    "transport": "stdio",
    "name": "context7",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-205026-a6f8",
    "source": "cli",
    "command": "uv run python main.py --target examples/public-servers.json --server markdownify",
    "startedAt": "2026-12-03T20:50:26+01:00",
    "transport": "stdio",
    "name": "markdownify",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-205038-001a",
    "source": "cli",
    "command": "uv run python main.py --target examples/github-filesystem.json",
    "startedAt": "2026-12-03T20:50:38+01:00",
    "transport": "stdio",
    "name": "github-filesystem",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      },
      {
        "owasp": "ASI01",
        "severity": "info"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-205046-e4bd",
    "source": "cli",
    "command": "uv run python main.py --target examples/github-playwright.json",
    "startedAt": "2026-12-03T20:50:46+01:00",
    "transport": "stdio",
    "name": "playwright",
    "findings": [
      {
        "owasp": "ASI03",
        "severity": "info"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI01",
        "severity": "info"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      },
      {
        "owasp": "ASI02"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-205055-4b74",
    "source": "cli",
    "command": "uv run python main.py --target examples/everything-http.json --allow-private",
    "startedAt": "2026-12-03T20:50:55+01:00",
    "transport": "http",
    "name": "everything-http",
    "findings": [
      {
        "owasp": "ASI03"
      }
    ],
    "error": null
  },
  {
    "id": "20261203-205055-6563",
    "source": "cli",
    "command": "uv run python main.py --target examples/everything-http.json",
    "startedAt": "2026-12-03T20:50:55+01:00",
    "transport": "http",
    "name": "everything-http",
    "findings": [],
    "error": "scan failed: refusing a private or local address"
  },
  {
    "id": "20261203-205103-9e37",
    "source": "cli",
    "command": "uv run python main.py",
    "startedAt": "2026-12-03T20:51:03+01:00",
    "transport": "stdio",
    "name": "lab",
    "findings": [],
    "error": "scan failed: [Errno 2] No such file or directory: 'docker'"
  },
  {
    "id": "20261203-210120-9731",
    "source": "web",
    "command": "uv run python main.py --target ../runs/configs/20261203-210120-9731.json --allow-private",
    "startedAt": "2026-12-03T21:01:20+01:00",
    "transport": "http",
    "name": "http://127.0.0.1:3001/mcp",
    "findings": [
      {
        "owasp": "ASI03"
      }
    ],
    "error": null
  }
] as Scan[]).slice().sort((a, b) =>
  (b.startedAt + b.id).localeCompare(a.startedAt + a.id),
)

export function commandTail(command: string): string {
  return command.replace('uv run python main.py ', '')
}

export function exampleServers(): string[] {
  const seen: string[] = []
  for (const scan of scans) {
    if (scan.source === 'cli' && scan.error == null && !seen.includes(scan.name)) seen.push(scan.name)
  }
  return seen
}

export function totals() {
  const done = scans.filter((scan) => scan.error == null)
  const findings = done.flatMap((scan) => scan.findings)
  const byRule = (Object.keys(RULES) as RuleId[]).map((id) => {
    const rows = findings.filter((finding) => finding.owasp.slice(0, 5) === id)
    const alerts = rows.filter(isAlert).length
    return { id, alerts, info: rows.length - alerts }
  })
  return {
    scans: scans.length,
    done: done.length,
    alerts: findings.filter(isAlert).length,
    info: findings.filter((finding) => !isAlert(finding)).length,
    servers: new Set(scans.map((scan) => scan.name)).size,
    byRule,
  }
}
