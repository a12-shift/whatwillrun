/** One step of a check, as skills/whatwillrun/scripts/route/case.py writes it. */
export type Step = {
  id: string
  stage: string
  title: string
  by: string
  state: 'waiting' | 'running' | 'done' | 'skipped' | 'failed' | 'yours'
  result: string
  tone: 'plain' | 'odd' | 'bad'
  seconds: number
}

export type Check = {
  folder: string
  name: string
  lang: string
  finished: number
  steps: Step[]
  found: { weight: string; text: string }[]
  isEarlier?: boolean // from the conversation before /clear, or from another one
  verdict: { answer: 'stop' | 'check' | 'nothing_found'; reason: string; by: string; advice: string } | null
}

declare module 'claude-code' {
  interface PluginState {
    whatwillrun: { check: Shaped<Check | null> }
  }
}
