import { expect, mock, test } from 'claude-code/testing'

import type { Check, Step } from '../types'

const step = (id: string, stage: string, state: Step['state'], more: Partial<Step> = {}): Step => ({
  id, stage, state, title: `Question ${id}`, by: 'Tool', result: '', tone: 'plain', seconds: 0, ...more,
})
const RUNNING: Check = {
  folder: 'C:/cases/one', name: 'setup.exe', lang: 'fr', finished: 0, verdict: null, found: [],
  steps: [step('type', 'identify', 'done', { result: 'programme Windows', seconds: 2.5 }), step('yara', 'known', 'running'), step('claims', 'judge', 'waiting')],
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
function engine(on: any, file: { now: Check | null; size: number }) {
  const opened: string[] = []
  const paths: string[] = []
  on('command.register', () => ({ value: { command: 'route' } }))
  on('session.start', (_: any, e: any) => ({ cwd: e.cwd }))
  on('session.id', () => ({ value: 'abc' }))
  on('env.get', (_: any, e: any) => ({ value: e.name === 'WHATWILLRUN_HOME' ? undefined : 'C:/me' }))
  on('fs.stat', (_: any, e: any) => {
    paths.push(e.path)
    if (!file.now) throw new Error('ENOENT')
    return { value: { kind: 'file', size: file.size, mtimeMs: file.size, isLink: false } }
  })
  on('fs.read', () => ({ value: JSON.stringify(file.now) }))
  on('ui.open', (_: any, e: any) => {
    opened.push(e.id)
    return { value: { isPlaced: true } }
  })
  return { opened, paths }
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
    expect((await ui.find({ type: 'Text', text: /programme Windows/ }))?.text).toBe('programme Windows')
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

test('without a check, the pane says what to do', async ($, on) => {
  const ui = await $.ui.mount({ ...PANE, surface: 'vscode' })
  expect((await ui.find({ type: 'Text' }))?.text).toMatch(/No check yet/)
  await ui.unmount()
})
