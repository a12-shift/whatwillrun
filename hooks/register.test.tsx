import { expect, mock, test } from 'claude-code/testing'

import type { Check, Step } from '../types'

const step = (id: string, stage: string, state: Step['state'], more: Partial<Step> = {}): Step => ({
  id, stage, state, title: `Question ${id}`, by: 'Tool', result: '', tone: 'plain', ...more,
})
const RUNNING: Check = {
  folder: 'C:/cases/one', name: 'setup.exe', lang: 'fr', finished: 0, verdict: null, found: [],
  steps: [step('type', 'identify', 'done', { result: 'programme Windows' }), step('yara', 'known', 'running'), step('claims', 'judge', 'waiting')],
}
const OVER: Check = {
  ...RUNNING, finished: 1,
  steps: [step('yara', 'known', 'done', { result: 'signalé', tone: 'bad' }), step('claims', 'judge', 'done')],
  verdict: { answer: 'stop', reason: '57 % des antivirus', by: 'claude', advice: 'Supprimez-le.' },
  found: [{ weight: 'proof', text: 'Signalé par 57 %' }],
}
const PANE = {
  plugin: 'whatwillrun', component: 'Pane', requestId: 'whatwillrun',
  props: { title: '', isFocused: false, bodyColumns: 40, placement: 'dock', scroll: { offset: 0, bodyRows: 30 }, view: {} },
} as const

/** The engine beneath: a file that changes, and the panes that were opened. */
function engine(on: any, file: { now: Check | null; size: number }, talk = { id: 'abc', withFile: 'abc' }, isPlaced = true) {
  const said: (string | undefined)[] = []
  const opened: string[] = []
  const titles: string[] = []
  const paths: string[] = []
  on('command.register', () => ({ value: { command: 'route' } }))
  on('session.start', (_: any, e: any) => ({ cwd: e.cwd }))
  on('session.end', (_: any, e: any) => ({ sessionId: e.sessionId }))
  on('session.id', () => ({ value: talk.id }))
  on('env.get', (_: any, e: any) => ({ value: e.name === 'WHATWILLRUN_HOME' ? undefined : 'C:/me' }))
  on('fs.stat', (_: any, e: any) => {
    paths.push(e.path)
    if (!file.now || !e.path.endsWith(`${talk.withFile}.json`)) throw new Error('ENOENT')
    return { value: { kind: 'file', size: file.size, mtimeMs: file.size, isLink: false } }
  })
  on('fs.list', () => ({ value: [{ name: `${talk.withFile}.json`, kind: 'file', size: 1, mtimeMs: 1, isLink: false }] }))
  on('turn.start', (_: any, e: any) => ({ turnId: e.turnId }))
  on('turn.complete', () => ({ text: '' }))
  on('ui.panes', () => ({ value: opened.length ? [{ id: 'whatwillrun', title: '', isShown: true, isFocused: false, isPlaced: true }] : [] }))
  on('fs.read', () => ({ value: JSON.stringify(file.now) }))
  on('ui.open', (_: any, e: any) => {
    opened.push(e.id)
    titles.push(e.title)
    return { value: isPlaced ? { isPlaced } : { isPlaced, reason: 'too narrow' } }
  })
  on('ui.status', (_: any, e: any) => {
    said.push(e.text)
    return { value: undefined }
  })
  return { opened, titles, paths, said }
}

test('the pane opens with the check, follows it, and ends on the answer', async ($, on) => {
  const clock = mock.clock(on)
  const file = { now: null as Check | null, size: 1 }
  const { opened, paths } = engine(on, file)
  await $.session.start({ cwd: '/', surface: 'vscode', isInteractive: true })
  await clock.advance(1000)
  expect(opened.length).toBe(0)
  expect(paths[0]?.replaceAll('\\', '/')).toBe('C:/me/.whatwillrun/live/abc.json')

  file.now = RUNNING
  await clock.advance(1000)
  expect(opened).toEqual(['whatwillrun'])
  for (const surface of ['terminal', 'desktop', 'vscode', 'mobile'] as const) {
    const ui = await $.ui.mount({ ...PANE, surface })
    expect(await ui.find({ type: 'Text', text: /programme Windows/ })).toBeUndefined() // nothing to note: one line is enough
    expect(await ui.find({ type: 'Text', text: /^Source : Tool$/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /Déjà connu/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /STOP/ })).toBeUndefined()
    await ui.unmount()
  }

  file.now = OVER
  file.size = 2
  await clock.advance(1000)
  expect(opened.length).toBe(1) // the person may have closed it: the same check does not open it again
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect(await ui.find({ type: 'Text', text: /^STOP/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /Supprimez-le/ })).toBeDefined()
  expect(await ui.find({ type: 'Button', text: /rapport complet/ })).toBeDefined()
  await ui.unmount()
})

test('/clear empties the state: the check comes back in the pane, until the new conversation has its own', async ($, on) => {
  const clock = mock.clock(on)
  const file = { now: OVER as Check | null, size: 1 }
  const talk = { id: 'abc', withFile: 'abc' }
  const { titles } = engine(on, file, talk)
  let state: any
  on('state.get', () => ({ value: { value: state, version: state ? 1 : 0 } }))
  on('state.set', (_: any, e: any) => {
    state = e.value
    return { value: { isSet: true, version: 1 } }
  })
  await $.session.start({ cwd: '/', surface: 'vscode', isInteractive: true })
  file.now = RUNNING
  await clock.advance(1000)
  file.now = OVER
  file.size = 2
  await clock.advance(1000)
  expect(titles).toEqual(['Vérification'])

  await $.session.end({ reason: 'clear', sessionId: 'abc', resume: { id: 'abc' } })
  state = undefined
  talk.id = 'new'
  await clock.advance(1000)
  expect(titles).toEqual(['Vérification', 'Vérification précédente'])
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect(await ui.find({ type: 'Text', text: /^STOP/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /conversation précédente/ })).toBeDefined()
  await ui.unmount()

  talk.withFile = 'new'
  file.now = { ...RUNNING, folder: 'C:/cases/two', name: 'other.exe' }
  file.size = 3
  await clock.advance(1000)
  expect(titles.at(-1)).toBe('Vérification')
  const next = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect(await next.find({ type: 'Text', text: /other\.exe/ })).toBeDefined()
  expect(await next.find({ type: 'Text', text: /conversation précédente/ })).toBeUndefined()
  await next.unmount()
})

test('/route in a new conversation shows the last check of the computer', async ($, on) => {
  const clock = mock.clock(on)
  engine(on, { now: OVER, size: 1 }, { id: 'new', withFile: 'abc' })
  await $.session.start({ cwd: '/', surface: 'vscode', isInteractive: true })
  await clock.advance(1000)
  await $.command.run({ command: 'route', args: '' })
  await clock.advance(1000)
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect(await ui.find({ type: 'Text', text: /^STOP/ })).toBeDefined()
  await ui.unmount()
})

const NATURE: Check = {
  ...OVER,
  verdict: { answer: 'check', reason: 'Risqué par nature', by: 'claude', advice: '' },
  nature: {
    malware: 'none', said: 'aucun signe dans ce qui a été lu', why: '', warning: 'Déconseillé : pas éthique, risque de bannissement',
    effects: [{ id: 'identity', text: 'Il change ce qui identifie le PC' }],
  },
}

test('a spoofer gets two answers, on every surface', async ($, on) => {
  const clock = mock.clock(on)
  engine(on, { now: { ...NATURE, finished: 0 }, size: 1 })
  await $.session.start({ cwd: '/', surface: 'vscode', isInteractive: true })
  await clock.advance(1000)
  for (const surface of ['terminal', 'desktop', 'vscode', 'mobile'] as const) {
    const ui = await $.ui.mount({ ...PANE, surface })
    for (const text of [/Est-ce un malware/, /Aucun signe dans ce qui a été lu/, /Ce qu’il fait au PC/, /identifie le PC/, /Déconseillé/]) {
      expect(await ui.find({ type: 'Text', text })).toBeDefined()
    }
    await ui.unmount()
  }
})

test('a terminal too narrow for the pane says where the check is, then leaves the line', async ($, on) => {
  const clock = mock.clock(on)
  const file = { now: RUNNING as Check | null, size: 1 }
  const { said } = engine(on, file, undefined, false)
  await $.session.start({ cwd: '/', surface: 'terminal', isInteractive: true })
  await clock.advance(1000)
  expect(said.at(-1)).toBe('whatwillrun 1/3 Question yara · /route')
  file.now = OVER
  file.size = 2
  await clock.advance(1000)
  expect(said.at(-1)).toBe('whatwillrun STOP · /route')
  await clock.advance(200_000)
  expect(said.at(-1)).toBeUndefined()
})

test('a lesson that is worth a ticket has its button, and nothing is opened before the press', async ($, on) => {
  const clock = mock.clock(on)
  const ran: string[][] = []
  const offer = { id: 4, title: "L'outil a encore raté ce piège", text: 'Le ticket est déjà écrit. Il sera public.', page: 'C:/me/.whatwillrun/learned/ticket-4.html' }
  const file = { now: OVER as Check | null, size: 1 }
  engine(on, file)
  on('session.machine', () => ({ value: { sysname: 'Windows_NT' } }))
  on('process.run', (_: any, e: any) => {
    ran.push(e.argv)
    return { value: { exitCode: 0, stdout: '', stderr: '' } }
  })
  await $.session.start({ cwd: '/', surface: 'vscode', isInteractive: true })
  await clock.advance(1000)
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect(await ui.find({ type: 'Button', text: /signaler/ })).toBeUndefined()
  file.now = { ...OVER, offer }
  file.size = 2
  await clock.advance(1000)
  expect(await ui.find({ type: 'Text', text: /encore raté/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /sera public/ })).toBeDefined()
  expect(ran.length).toBe(0)
  await ui.press({ key: 'ticket' })
  await clock.advance(10)
  expect(ran).toEqual([['explorer.exe', 'C:\\me\\.whatwillrun\\learned\\ticket-4.html']])
  await ui.unmount()
})

test('any check says whether it is malware, what will happen, and can be shared after a press', async ($, on) => {
  const clock = mock.clock(on)
  const ran: string[][] = []
  const told: Check = {
    ...OVER,
    steps: [...OVER.steps, step('capa', 'read', 'unable', { result: "je n'ai pas pu le lire", tone: 'good' })],
    malware: { state: 'found', said: 'oui : un voleur de mots de passe', risk: '', why: 'Regarde les secrets de Chrome', for: [] },
    happens: [{ text: 'Il envoie vos cookies à un inconnu', how: 'app.js ligne 12', by: 'claude' }],
    publish: 'C:/cases/one/publish.html',
    further: 'C:/cases/one/further.html',
  }
  engine(on, { now: told, size: 1 })
  on('session.machine', () => ({ value: { sysname: 'Windows_NT' } }))
  on('process.run', (_: any, e: any) => {
    ran.push(e.argv)
    return { value: { exitCode: 0, stdout: '', stderr: '' } }
  })
  await $.session.start({ cwd: '/', surface: 'vscode', isInteractive: true })
  await clock.advance(1000)
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect(await ui.find({ type: 'Text', text: /Oui : un voleur/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /vos cookies/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /sans alerte/ })).toBeUndefined() // what could not look is never "clear"
  expect(ran.length).toBe(0)
  await ui.press({ key: 'publish' })
  await clock.advance(10)
  await ui.press({ key: 'further' })
  await clock.advance(10)
  expect(ran).toEqual([['explorer.exe', 'C:\\cases\\one\\publish.html'], ['explorer.exe', 'C:\\cases\\one\\further.html']])
  await ui.unmount()
})

test('the first route is drawn like a check', async ($, on) => {
  const clock = mock.clock(on)
  const steps = [step('system', 'computer', 'done'), step('tool-7z', 'install', 'done', { result: 'prêt' }), step('try', 'ready', 'done', { result: 'STOP' })]
  engine(on, { now: { ...RUNNING, name: 'Mise en route', steps, verdict: { answer: 'ready', reason: 'Tout est en place', by: 'rules', advice: '' } }, size: 1 })
  await $.session.start({ cwd: '/', surface: 'desktop', isInteractive: true })
  await clock.advance(1000)
  const ui = await $.ui.mount({ ...PANE, surface: 'desktop' })
  for (const text of [/^PRÊTE$/, /Outils d'analyse/, /Premier essai/]) expect(await ui.find({ type: 'Text', text })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /Claude lit encore/ })).toBeUndefined()
  await ui.unmount()
})

const RULED: Check = {
  ...RUNNING, finished: 0,
  steps: [
    step('type', 'identify', 'done', { result: 'programme Windows' }),
    step('signed', 'identify', 'done', { result: 'personne', tone: 'odd', by: 'Authenticode' }),
    step('yara', 'known', 'done', { result: 'aucune famille', tone: 'good' }),
    step('traces', 'read', 'done', { result: 'regarde', tone: 'bad', why: ['Regarde les secrets de : Chrome'] }),
    step('project', 'origin', 'yours', { by: 'Claude' }),
    step('claims', 'judge', 'yours', { by: 'Claude' }),
  ],
  verdict: { answer: 'nothing_found', reason: 'Rien', by: 'rules', advice: '' },
}

test('what is fine is one green line, what is not is said with its source, and one press shows the rest', async ($, on) => {
  const clock = mock.clock(on)
  engine(on, { now: RULED, size: 1 })
  await $.session.start({ cwd: '/', surface: 'vscode', isInteractive: true })
  await clock.advance(1000)
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect((await ui.find({ type: 'Text', text: /^1 sans alerte$/ }))?.props.color).toBe('success')
  expect((await ui.find({ type: 'Text', text: /^personne$/ }))?.props.color).toBe('warning')
  expect((await ui.find({ type: 'Text', text: /secrets de : Chrome/ }))?.props.color).toBe('error')
  expect(await ui.find({ type: 'Text', text: /^Source : Authenticode$/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /aucune famille/ })).toBeUndefined()
  await ui.press({ key: 'whole' })
  expect((await ui.find({ type: 'Text', text: /aucune famille/ }))?.props.color).toBe('success')
  expect((await ui.find({ type: 'Text', text: /programme Windows/ }))?.props.color).toBeUndefined()
  await ui.unmount()
})

test('the steps of Claude are in progress only while Claude works, and nothing is green before its answer', async ($, on) => {
  const clock = mock.clock(on)
  const file = { now: RULED as Check | null, size: 1 }
  engine(on, file)
  await $.session.start({ cwd: '/', surface: 'vscode', isInteractive: true })
  await clock.advance(1000)
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  const said = async (state: string) => (await ui.findAll({ type: 'Text', text: `Vérification par Claude : ${state}` })).length
  expect([await said('en cours'), await said("en file d'attente")]).toEqual([0, 2])
  await $.turn.start({ text: '', turnId: 'one' })
  expect([await said('en cours'), await said("en file d'attente")]).toEqual([1, 1])
  await $.turn.complete({ turnId: 'one', text: '', reason: 'answer' } as any)
  expect([await said('en cours'), await said("en file d'attente")]).toEqual([0, 2])
  expect((await ui.find({ type: 'Text', text: /^RIEN TROUVÉ/ }))?.props.color).toBeUndefined()

  file.now = {
    ...RULED, finished: 1, verdict: { ...RULED.verdict!, by: 'claude' },
    steps: RULED.steps.map(one => (one.by === 'Claude' ? { ...one, state: 'done', tone: 'good', result: 'le vrai site' } : one)),
  }
  file.size = 2
  await clock.advance(1000)
  expect((await ui.find({ type: 'Text', text: /^RIEN TROUVÉ/ }))?.props.color).toBe('success')
  expect(await ui.find({ type: 'Text', text: /provisoire/ })).toBeUndefined()
  await ui.press({ key: 'whole' })
  expect((await ui.findAll({ type: 'Text', text: 'Vérifié par Claude' })).length).toBe(2)
  await ui.unmount()
})

test('without a check, the pane says what to do', async ($, on) => {
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect((await ui.find({ type: 'Text' }))?.text).toMatch(/No check yet/)
  await ui.unmount()
})
