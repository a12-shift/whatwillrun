/** One step of a check, as skills/whatwillrun/scripts/route/case.py writes it. */
export type Step = {
  id: string
  stage: string
  title: string
  by: string
  state: 'waiting' | 'running' | 'done' | 'skipped' | 'unable' | 'failed' | 'yours' // unable: it should have looked and could not
  result: string
  tone: 'good' | 'plain' | 'odd' | 'bad' // good: it looked for something bad and met none. Never "safe"
  why?: string[] // what makes it odd or bad
}

export type Check = {
  folder: string
  name: string
  lang: string
  finished: number
  steps: Step[]
  found: { weight: string; text: string }[]
  apart?: string[] // what was found outside of the steps
  isEarlier?: boolean // from the conversation before /clear, or from another one
  isWorking?: boolean // Claude is in a turn
  /** For a tool that is risky by nature: whether it is malware, and what it does to the computer, apart. */
  nature?: {
    malware: 'found' | 'signs' | 'unsettled' | 'none'
    said: string
    why: string
    effects: { id: string; text: string }[]
    warning: string
  } | null
  /** For any check: whether it is malware, of which kind, and what shows it. */
  malware?: { state: 'found' | 'signs' | 'unsettled' | 'none'; said: string; risk: string; why: string; for: { text: string; by: string }[] } | null
  /** What will happen if it is run, and how it is known: the words of Claude first. */
  happens?: { text: string; how: string; by: string }[]
  /** A part of the program stays closed: the page that says what can still be done elsewhere, and what it costs. */
  further?: string
  /** The page that shows what others would see of this report. The person posts it themselves, or not. */
  publish?: string
  /** A ticket already written, that the person may send: one lesson is offered once. `page` leads to GitHub. */
  offer?: { title?: string; text?: string; page?: string }
  verdict: { answer: 'stop' | 'check' | 'nothing_found' | 'ready' | 'incomplete'; reason: string; by: string; advice: string } | null
}

declare module 'claude-code' {
  interface PluginState {
    whatwillrun: { check: Shaped<Check | null>; whole: boolean }
  }
}
