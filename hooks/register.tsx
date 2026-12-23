import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

import type { Check, Step } from '../types'

const PANE = 'whatwillrun'
const EVERY = 500
const STAYS = 180_000
const check = atom({ plugin: 'whatwillrun', key: 'check' } as const, null, { shape: 'check-1' })

const STAGES: [id: string, english: string, french: string][] = [
  ['identify', 'Identify', 'Identifier'],
  ['open', 'Open', 'Ouvrir'],
  ['known', 'Already known?', 'Déjà connu ?'],
  ['read', 'Read inside', 'Lire dedans'],
  ['origin', 'Where it comes from', "D'où ça vient"],
  ['judge', 'Judge', 'Juger'],
  ['computer', 'This computer', 'Cet ordinateur'],
  ['install', 'Analysis tools', "Outils d'analyse"],
  ['sources', 'Sources', 'Sources'],
  ['ready', 'First try', 'Premier essai'],
]
const ANSWERS = {
  stop: { color: 'error', english: 'STOP: do not run it', french: 'STOP : ne le lancez pas' },
  check: { color: 'warning', english: 'CHECK FIRST: not proven safe', french: "À VÉRIFIER : rien ne prouve qu'il est sûr" },
  nothing_found: { color: undefined, english: 'NOTHING FOUND', french: "RIEN TROUVÉ : rien n'est ressorti" },
  ready: { color: undefined, english: 'READY', french: 'PRÊTE' },
  incomplete: { color: 'warning', english: 'SOMETHING IS MISSING', french: 'IL MANQUE QUELQUE CHOSE' },
} as const
const MALWARE = { found: 'error', signs: 'warning', unsettled: 'warning', none: undefined } as const

const isOver = (step: Step) => step.state === 'done' || step.state === 'skipped' || step.state === 'failed'

/** The sign in front of a step, and its color. The words beside it say the same thing. */
function sign(step: Step): { text: string; color?: 'error' | 'warning' | 'claude' } {
  if (step.state === 'running') return { text: '●', color: 'claude' }
  if (step.state === 'yours') return { text: '○', color: 'claude' }
  if (step.state === 'waiting') return { text: '○' }
  if (step.state === 'skipped') return { text: '–' }
  if (step.state === 'failed') return { text: '?', color: 'warning' }
  if (step.tone === 'bad') return { text: '✕', color: 'error' }
  if (step.tone === 'odd') return { text: '!', color: 'warning' }
  return { text: '✓' }
}

function time(seconds: number, isFrench: boolean): string {
  if (seconds < 0.05) return ''
  if (seconds >= 60) return `${Math.floor(seconds / 60)} min ${String(Math.floor(seconds % 60)).padStart(2, '0')} s`
  const text = `${seconds < 10 ? seconds.toFixed(1) : Math.round(seconds)} s`
  return isFrench ? text.replace('.', ',') : text
}

const title = (told: Check, isEarlier: boolean) =>
  told.lang === 'fr' ? (isEarlier ? 'Vérification précédente' : 'Vérification') : isEarlier ? 'Earlier check' : 'Check'

/** One line for a terminal that is too narrow to seat the panel by itself. */
function brief(told: Check): string {
  const isFrench = told.lang === 'fr'
  const now = told.steps.find(step => step.state === 'running')
  const answer = told.verdict && !now ? ANSWERS[told.verdict.answer] : undefined
  const said = answer
    ? (isFrench ? answer.french : answer.english).split(/ ?: /)[0]
    : `${told.steps.filter(isOver).length}/${told.steps.length} ${now?.title ?? ''}`.trim()
  return `whatwillrun ${said} · /route`
}

/** Where the scripts write the check of each conversation, one file for each. */
async function live($: EngineInterface): Promise<string> {
  const own = await $.env.get('WHATWILLRUN_HOME')
  const person = (await $.env.get('USERPROFILE')) ?? (await $.env.get('HOME')) ?? ''
  return `${own ?? `${person}/.whatwillrun`}/live`
}

export const register: Register = on => {
  let seen = '' // the last writing that was drawn
  let opened = '' // the check whose pane was opened
  let shown = '' // the conversation whose check is drawn
  let earlier = '' // another conversation, whose check stays here until this one has its own
  let isNarrow = false // no room beside the conversation: one line says where the check is
  let leaves = 0 // when that line goes away, once the answer is there

  // /clear gives the conversation a new name and empties its state. The check that was beside it is still true.
  on('session.end', ($, e, next) => {
    if (e.reason === 'clear') earlier = shown
    return next(e)
  })

  on('session.start', async ($, e, next) => {
    await $.command.register({ name: 'route', description: 'Show the route of the last check of whatwillrun' })
    const folder = await live($)

    // The scripts write this file at every step. Nothing is drawn that they did not do.
    const look = async () => {
      if (leaves && (await $.clock.now()) > leaves) {
        $.ui.status(undefined)
        leaves = 0
        isNarrow = false
      }
      const own = await $.session.id()
      const find = (id: string) => $.fs.stat(`${folder}/${id}.json`).catch(() => undefined)
      const mine = await find(own)
      const id = mine || !earlier ? own : earlier
      const now = mine ?? (id === own ? undefined : await find(id))
      if (!now) return
      const mark = `${id}/${now.mtimeMs}/${now.size}`
      const held = await read($, check)
      if (mark === seen && held) return
      let told: Check
      try {
        told = JSON.parse(await $.fs.read(`${folder}/${id}.json`)) as Check
      } catch {
        return // read again at the next turn of the clock
      }
      const isEarlier = id !== own
      await update($, check, () => ({ ...told, isEarlier }))
      const isMoved = isEarlier && !held
      seen = mark
      shown = id
      if (isMoved ? (await $.ui.panes()).some(pane => pane.id === PANE && pane.isShown) : told.folder !== opened && !told.finished) {
        opened = told.folder // closed by the person, it stays closed until the next check
        isNarrow = !(await $.ui.open({ id: PANE, title: title(told, isEarlier) })).isPlaced
      }
      if (isNarrow && !isEarlier) {
        $.ui.status(brief(told))
        leaves = told.finished ? (await $.clock.now()) + STAYS : 0
      }
    }
    $.clock.every(EVERY, () => void look())
    return next(e)
  })

  on('command.run', { command: 'route' }, async $ => {
    if (isNarrow) $.ui.status(undefined)
    isNarrow = false
    leaves = 0
    const told = await read($, check)
    if (!told) {
      const files = await $.fs.list(await live($)).catch(() => [])
      const last = files.filter(file => file.name.endsWith('.json')).sort((a, b) => b.mtimeMs - a.mtimeMs)[0]
      earlier = last ? last.name.slice(0, -5) : ''
    }
    await $.ui.open({ id: PANE, title: told ? title(told, told.isEarlier ?? false) : 'whatwillrun' })
    return { text: 'whatwillrun' }
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Button, Progress, Text } = $.ui.resolve(e)
    const told = await read($, check)
    if (!told) {
      return (
        <Box flexDirection="column">
          <Text>No check yet. Give Claude a file, a link, a command or a project.</Text>
          <Text dimColor>The first time, type /whatwillrun:setup: it shows what is ready and what is missing.</Text>
        </Box>
      )
    }

    const isFrench = told.lang === 'fr'
    const say = (english: string, french: string) => (isFrench ? french : english)
    const over = told.steps.filter(isOver).length
    const now = told.steps.find(step => step.state === 'running')
    const answer = told.verdict && !now ? ANSWERS[told.verdict.answer] : undefined
    const show = () =>
      void (async () => {
        const report = `${told.folder}/report.html`
        const { sysname } = await $.session.machine()
        const windows = /windows/i.test(sysname)
        await $.process.run(windows ? ['explorer.exe', report.replaceAll('/', '\\')] : [/darwin/i.test(sysname) ? 'open' : 'xdg-open', report])
      })().catch(() => $.ui.toast(told.folder))

    return (
      <Box flexDirection="column" gap={1}>
        <Box flexDirection="column">
          <Text weight="semibold">{told.name}</Text>
          {told.isEarlier ? <Text dimColor size="footnote">{say('From an earlier conversation', "D'une conversation précédente")}</Text> : null}
          {answer ? (
            <Text weight="semibold" color={answer.color}>{say(answer.english, answer.french)}</Text>
          ) : (
            <Progress
              label={now ? now.title : say('Starting', 'Démarrage')}
              value={over}
              max={Math.max(told.steps.length, 1)}
              valueText={`${over}/${told.steps.length}`}
            />
          )}
          {answer && told.verdict && <Text>{told.verdict.reason}</Text>}
          {answer && told.verdict?.advice ? <Text weight="medium">{told.verdict.advice}</Text> : null}
          {answer && told.verdict?.by === 'rules' && !(told.verdict.answer === 'ready' || told.verdict.answer === 'incomplete') ? (
            <Text dimColor>{say('Answer of the rules. Claude still reads and concludes.', 'Réponse des règles. Claude lit encore, puis conclut.')}</Text>
          ) : null}
        </Box>

        {told.nature && !now ? (
          <Box flexDirection="column" gap={1}>
            <Box flexDirection="column">
              <Text weight="semibold">{say('Is it malware?', 'Est-ce un malware ?')}</Text>
              <Text color={MALWARE[told.nature.malware]}>{told.nature.said[0]?.toUpperCase() + told.nature.said.slice(1)}</Text>
              {told.nature.why ? <Text dimColor size="footnote">{told.nature.why}</Text> : null}
            </Box>
            <Box flexDirection="column">
              <Text weight="semibold">{say('What it does to the computer', 'Ce qu’il fait au PC')}</Text>
              {told.nature.effects.map(one => (
                <Text color="warning">{one.text}</Text>
              ))}
              <Text weight="medium">{`${told.nature.warning}.`}</Text>
            </Box>
          </Box>
        ) : null}

        {STAGES.map(([id, english, french]) => {
          const steps = told.steps.filter(step => step.stage === id)
          if (!steps.length) return null
          return (
            <Box flexDirection="column">
              <Text weight="semibold" dimColor={steps.every(step => step.state === 'waiting')}>{say(english, french)}</Text>
              {steps.map(step => {
                const { text, color } = sign(step)
                const by = [step.by, time(step.seconds, isFrench)].filter(Boolean).join(' · ')
                const result = step.state === 'running' ? say('in progress', 'en cours') : step.state === 'yours' ? say('Claude reads', 'à lire par Claude') : step.result
                return (
                  <Box flexDirection="row" gap={1}>
                    <Box width={2} flexShrink={0}>
                      <Text color={color} dimColor={!color}>{text}</Text>
                    </Box>
                    <Box flexDirection="column" flexGrow={1} flexShrink={1}>
                      <Text dimColor={step.state === 'waiting' || step.state === 'skipped'}>{step.title}</Text>
                      {result ? <Text dimColor={!color} color={color} size="footnote">{result}</Text> : null}
                      <Text dimColor size="caption">{by}</Text>
                    </Box>
                  </Box>
                )
              })}
            </Box>
          )
        })}

        {told.found.length > 0 && (
          <Box flexDirection="column">
            <Text weight="semibold">{say('What came out', 'Ce qui est ressorti')}</Text>
            {told.found.map(one => (
              <Text color={one.weight === 'proof' ? 'error' : 'warning'}>{one.text}</Text>
            ))}
          </Box>
        )}
        <Box flexDirection="row">
          <Button key="report" label={say('Open the full report', 'Ouvrir le rapport complet')} onPress={show} />
        </Box>
      </Box>
    )
  })
}
