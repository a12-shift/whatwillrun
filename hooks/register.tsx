import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

import type { Check, Step } from '../types'

const PANE = 'whatwillrun'
const EVERY = 500
const STAYS = 180_000
const check = atom({ plugin: 'whatwillrun', key: 'check' } as const, null, { shape: 'check-2' })
const whole = atom({ plugin: 'whatwillrun', key: 'whole' } as const, false) // every step, or only those that matter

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
  check: { color: 'warning', english: 'CHECK FIRST: do not run it yet', french: 'À VÉRIFIER : ne le lancez pas encore' },
  nothing_found: { color: 'success', english: 'NOTHING FOUND', french: "RIEN TROUVÉ : rien n'est ressorti" },
  ready: { color: 'success', english: 'READY', french: 'PRÊTE' },
  incomplete: { color: 'warning', english: 'SOMETHING IS MISSING', french: 'IL MANQUE QUELQUE CHOSE' },
} as const
const MALWARE = { found: 'error', signs: 'warning', unsettled: 'warning', none: 'success' } as const

/** How a step looks, the most urgent first: a stage takes the look of its most urgent step. */
const LOOKS = {
  bad: { sign: '✕', color: 'error' },
  odd: { sign: '!', color: 'warning' },
  now: { sign: '●', color: 'claude' },
  next: { sign: '○', color: undefined },
  good: { sign: '✓', color: 'success' },
  plain: { sign: '•', color: undefined },
  unable: { sign: '?', color: undefined },
  skipped: { sign: '–', color: undefined },
} as const
type Look = keyof typeof LOOKS
const URGENT = Object.keys(LOOKS) as Look[]

const isOver = (step: Step) => ['done', 'skipped', 'unable', 'failed'].includes(step.state)

/** `doing`: the step that Claude is on. The words beside a sign always say the same thing as its color. */
function look(step: Step, doing?: Step): Look {
  if (step.state === 'running' || step === doing) return 'now'
  if (step.state === 'waiting' || step.state === 'yours') return 'next'
  if (step.tone === 'bad' || step.tone === 'odd') return step.tone
  if (step.state === 'unable' || step.state === 'failed') return 'unable' // it says nothing, and must not look like "nothing found"
  if (step.state !== 'done') return 'skipped'
  return step.tone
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

/** Whether Claude is at work: only then is one of its steps in progress. */
async function tell($: EngineInterface, isWorking: boolean): Promise<void> {
  await update($, check, held => (held && held.isWorking !== isWorking ? { ...held, isWorking } : held))
}

export const register: Register = on => {
  let seen = '' // the last writing that was drawn
  let opened = '' // the check whose pane was opened
  let shown = '' // the conversation whose check is drawn
  let earlier = '' // another conversation, whose check stays here until this one has its own
  let isNarrow = false // no room beside the conversation: one line says where the check is
  let leaves = 0 // when that line goes away, once the answer is there

  // Claude does its steps during its turns, and those of its agents. Out of them, a step waits.
  const turns = new Set<string>()
  on('turn.start', async ($, e, next) => {
    turns.add(e.turnId)
    await tell($, turns.size > 0)
    return next(e)
  })
  on('turn.complete', async ($, e, next) => {
    turns.delete(e.turnId)
    await tell($, turns.size > 0)
    return next(e)
  })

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
      await update($, check, () => ({ ...told, isEarlier, isWorking: turns.size > 0 }))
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

    const isWhole = await read($, whole)
    const isFrench = told.lang === 'fr'
    const say = (english: string, french: string) => (isFrench ? french : english)
    const over = told.steps.filter(isOver).length
    const now = told.steps.find(step => step.state === 'running')
    const answer = told.verdict && !now ? ANSWERS[told.verdict.answer] : undefined
    const isSetup = told.steps.some(step => step.stage === 'install')
    const isLeft = answer && told.verdict?.by === 'rules' && !isSetup // Claude has not concluded
    const doing = isLeft && told.isWorking && !told.isEarlier ? told.steps.find(step => step.state === 'yours') : undefined
    // Nothing is green before the end: a first "nothing found" is not an answer yet.
    const color = isLeft && told.verdict?.answer === 'nothing_found' ? undefined : answer?.color
    const show = (page: string) =>
      void (async () => {
        const { sysname } = await $.session.machine()
        const windows = /windows/i.test(sysname)
        await $.process.run(windows ? ['explorer.exe', page.replaceAll('/', '\\')] : [/darwin/i.test(sysname) ? 'open' : 'xdg-open', page])
      })().catch(() => $.ui.toast(page))
    const ticket = told.offer?.page
    const malware = told.malware ?? (told.nature ? { ...told.nature, state: told.nature.malware } : undefined)
    const publish = told.finished ? told.publish : undefined
    const further = told.finished ? told.further : undefined

    /** What a step answers, then who says it. */
    const lines = (step: Step, as: Look): { said: string[]; from: string } => {
      if (step.by === 'Claude') {
        if (isOver(step)) return { said: [step.result], from: say('Checked by Claude', 'Vérifié par Claude') }
        const state = as === 'now' ? say('in progress', 'en cours') : told.isEarlier ? say('not done', 'pas faite') : say('in the queue', "en file d'attente")
        return { said: [say(`Check by Claude: ${state}`, `Vérification par Claude : ${state}`)], from: '' }
      }
      const isMany = step.by.includes(', ')
      const from = step.by && `${say(isMany ? 'Sources' : 'Source', isMany ? 'Sources ' : 'Source ')}: ${step.by}`
      if (!isOver(step)) return { said: [], from }
      return { said: (as === 'bad' || as === 'odd') && step.why?.length && step.state === 'done' ? step.why : [step.result], from }
    }

    return (
      <Box flexDirection="column" gap={1}>
        <Box flexDirection="column">
          <Text weight="semibold">{told.name}</Text>
          {told.isEarlier ? <Text dimColor size="footnote">{say('From an earlier conversation', "D'une conversation précédente")}</Text> : null}
          {answer ? (
            <Text weight="bold" size="heading" color={color}>{say(answer.english, answer.french)}</Text>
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
          {isLeft ? (
            <Text dimColor size="footnote">
              {told.isEarlier
                ? say('Answer of the rules: Claude did not conclude.', "Réponse des règles : Claude n'a pas conclu.")
                : say('Answer so far: Claude still checks, then concludes.', 'Réponse provisoire : Claude vérifie encore, puis conclut.')}
            </Text>
          ) : null}
          {answer ? told.apart?.map(text => <Text color={told.verdict?.answer === 'stop' ? 'error' : 'warning'}>{text}</Text>) : null}
        </Box>

        {malware && !now ? (
          <Box flexDirection="column">
            <Text weight="semibold">{say('Is it malware?', 'Est-ce un malware ?')}</Text>
            <Text color={isLeft && malware.state === 'none' ? undefined : MALWARE[malware.state]}>{malware.said[0]?.toUpperCase() + malware.said.slice(1)}</Text>
            {malware.why ? <Text dimColor size="footnote">{malware.why}</Text> : null}
          </Box>
        ) : null}
        {told.happens?.length && !now ? (
          <Box flexDirection="column">
            <Text weight="semibold">{say('If you run it', 'Si vous le lancez')}</Text>
            {told.happens.slice(0, isWhole ? 6 : 3).map(one => (
              <Text>{one.text}</Text>
            ))}
          </Box>
        ) : null}
        {told.nature && !now ? (
          <Box flexDirection="column">
            <Text weight="semibold">{say('What it does to the computer', 'Ce qu’il fait au PC')}</Text>
            {told.nature.effects.map(one => (
              <Text color="warning">{one.text}</Text>
            ))}
            <Text weight="medium">{`${told.nature.warning}.`}</Text>
          </Box>
        ) : null}

        <Box flexDirection="column">
          {STAGES.map(([id, english, french]) => {
            const steps = told.steps.filter(step => step.stage === id).map(step => ({ step, as: look(step, doing) }))
            if (!steps.length) return null
            const count = (as: Look) => steps.filter(one => one.as === as).length
            const worst = URGENT.find(as => count(as)) ?? 'plain'
            const parts: [Look, string][] = []
            if (count('bad')) parts.push(['bad', `${count('bad')} ${say('alert', 'alerte')}${count('bad') > 1 ? 's' : ''}`])
            if (count('odd')) parts.push(['odd', `${count('odd')} ${say('to note', 'à noter')}`])
            if (count('good')) parts.push(['good', `${count('good')} ${isSetup ? say('ready', 'en place') : say('clear', 'sans alerte')}`])
            if (count('now')) parts.push(['now', say('in progress', 'en cours')])
            else if (!parts.length) parts.push([worst, worst === 'next' ? say('in the queue', 'en attente') : worst === 'skipped' ? say('not done', 'pas fait') : say('done', 'fait')])
            const shown = isWhole
              ? steps
              : URGENT.slice(0, URGENT.indexOf('next') + 1).flatMap(as => steps.filter(one => one.as === as && one.step.state !== 'waiting'))
            const mark = (as: Look) => (
              <Box width={2} flexShrink={0}>
                <Text color={LOOKS[as].color} dimColor={!LOOKS[as].color}>{LOOKS[as].sign}</Text>
              </Box>
            )
            return (
              <Box flexDirection="column" marginBottom={shown.length ? 1 : 0}>
                <Box flexDirection="row" gap={1}>
                  {mark(worst)}
                  <Box flexGrow={1} flexShrink={1}>
                    <Text weight="semibold" dimColor={worst === 'next'}>{say(english, french)}</Text>
                  </Box>
                  <Box flexDirection="row" gap={1} flexShrink={0}>
                    {parts.map(([as, text]) => (
                      <Text size="footnote" color={LOOKS[as].color} dimColor={!LOOKS[as].color}>{text}</Text>
                    ))}
                  </Box>
                </Box>
                {shown.map(({ step, as }) => {
                  const { said, from } = lines(step, as)
                  const { color } = LOOKS[as]
                  return (
                    <Box flexDirection="row" gap={1} marginLeft={2} marginTop={isWhole ? 1 : 0}>
                      {mark(as)}
                      <Box flexDirection="column" flexGrow={1} flexShrink={1}>
                        <Text dimColor={as === 'next' || as === 'skipped'}>{step.title}</Text>
                        {said.filter(Boolean).map(text => (
                          <Text color={color} dimColor={!color} size="footnote" maxLines={isWhole ? 12 : 3}>{text}</Text>
                        ))}
                        {from ? <Text dimColor size="caption">{from}</Text> : null}
                      </Box>
                    </Box>
                  )
                })}
              </Box>
            )
          })}
        </Box>

        {further && !now ? (
          <Box flexDirection="column">
            <Text weight="semibold">{say('A part of it stays closed', 'Une partie reste fermée')}</Text>
            <Text dimColor size="footnote">{say('Another computer can open it. You choose: nothing is sent from here.', "Un autre ordinateur peut l'ouvrir. C'est vous qui choisissez : rien n'est envoyé d'ici.")}</Text>
            <Button key="further" label={say('Go further: see how', 'Aller plus loin : voir comment')} onPress={() => show(further)} />
          </Box>
        ) : null}
        {ticket && !now ? (
          <Box flexDirection="column">
            <Text weight="semibold">{told.offer?.title}</Text>
            <Text dimColor size="footnote">{told.offer?.text}</Text>
            <Button key="ticket" label={say('Report it: nothing to write', 'Le signaler : rien à écrire')} onPress={() => show(ticket)} />
          </Box>
        ) : null}

        <Box flexDirection="row" gap={1}>
          <Button key="whole" label={isWhole ? say('Show less', 'Réduire') : say('Show every step', 'Voir toutes les étapes')} onPress={() => update($, whole, is => !is)} />
          <Button key="report" label={say('Open the full report', 'Ouvrir le rapport complet')} onPress={() => show(`${told.folder}/report.html`)} />
          {publish ? <Button key="publish" label={say('Share it: see what others would read', 'Le partager : voir ce que les autres liraient')} onPress={() => show(publish)} /> : null}
        </Box>
      </Box>
    )
  })
}
