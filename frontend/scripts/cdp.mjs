// 通过 Chrome DevTools Protocol 驱动无头 Edge，验证 VulnGuard 前端页面。
// 用法: node --experimental-websocket scripts/cdp.mjs
import { writeFileSync } from 'node:fs'

const CDP_HTTP = 'http://127.0.0.1:9222'
const BASE = process.env.VG_BASE || 'http://127.0.0.1:8080'

let ws
let msgId = 0
const pending = new Map()

function send(method, params = {}, sessionId) {
  const id = ++msgId
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject })
    ws.send(JSON.stringify({ id, method, params, sessionId }))
  })
}

async function connect() {
  const targets = await (await fetch(`${CDP_HTTP}/json/list`)).json()
  const page = targets.find((t) => t.type === 'page')
  ws = new WebSocket(page.webSocketDebuggerUrl)
  await new Promise((resolve) => ws.addEventListener('open', resolve))
  ws.addEventListener('message', (event) => {
    const msg = JSON.parse(event.data)
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id)
      pending.delete(msg.id)
      if (msg.error) reject(new Error(`${msg.error.message} (${JSON.stringify(msg.error.data ?? '')})`))
      else resolve(msg.result)
    }
  })
  await send('Page.enable')
  await send('Runtime.enable')
  await send('Network.enable')
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

async function goto(url) {
  await send('Page.navigate', { url })
  await sleep(1200)
}

async function evaluate(expression) {
  const res = await send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  })
  if (res.exceptionDetails) {
    throw new Error(`evaluate failed: ${JSON.stringify(res.exceptionDetails)}`)
  }
  return res.result.value
}

async function text() {
  return evaluate('document.body.innerText')
}

async function screenshot(name) {
  const res = await send('Page.captureScreenshot', { format: 'png' })
  writeFileSync(name, Buffer.from(res.data, 'base64'))
}

async function clickByText(selector, needle) {
  const ok = await evaluate(`(() => {
    const norm = (s) => (s || '').replace(/\\s+/g, '');
    const el = [...document.querySelectorAll(${JSON.stringify(selector)})]
      .find((e) => norm(e.innerText).includes(norm(${JSON.stringify(needle)})));
    if (!el) return false;
    el.click();
    return true;
  })()`)
  if (!ok) throw new Error(`未找到可点击元素: ${selector} 含 "${needle}"`)
  await sleep(900)
}

/** 用原生 setter 触发 React 的 onChange。 */
async function setInput(selector, value, index = 0) {
  const ok = await evaluate(`(() => {
    const el = document.querySelectorAll(${JSON.stringify(selector)})[${index}];
    if (!el) return false;
    const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
    setter.call(el, ${JSON.stringify(value)});
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  })()`)
  if (!ok) throw new Error(`未找到输入框: ${selector}[${index}]`)
  await sleep(300)
}

const results = []
function report(name, value) {
  results.push({ name, value })
  console.log(`\n=== ${name} ===\n${value}`)
}

await connect()
await send('Network.clearBrowserCookies')

// 1. 登录页
await goto(BASE)
report('登录页文本', (await text()).trim().slice(0, 600))
await screenshot('shot-login.png')

// 2. 登录
const hasLoginForm = await evaluate('!!document.querySelector(\'input[type="password"]\')')
if (hasLoginForm) {
  await setInput('input[type="text"], input:not([type])', 'faraday')
  await setInput('input[type="password"]', 'vulnguard-admin')
  await clickByText('button', '登录')
  await sleep(2500)
}
report('登录后地址栏', await evaluate('location.pathname'))
report('登录后页面文本', (await text()).trim().slice(0, 900))
await screenshot('shot-after-login.png')

// 3. 工作区列表
await goto(`${BASE}/workspaces`)
await sleep(1200)
report('工作区列表文本', (await text()).trim().slice(0, 900))
await screenshot('shot-workspaces.png')

// 4. 工作台
await goto(`${BASE}/workspaces/vg_e2e/dashboard`)
await sleep(1800)
report('工作台文本', (await text()).trim().slice(0, 1200))
await screenshot('shot-dashboard.png')

// 5. 漏洞列表
await goto(`${BASE}/workspaces/vg_e2e/vulns`)
await sleep(1800)
report('漏洞列表文本', (await text()).trim().slice(0, 1400))
report(
  '漏洞表格行',
  await evaluate(`(() => [...document.querySelectorAll('tbody tr')]
    .map((tr) => [...tr.querySelectorAll('td')].map((td) => td.innerText.replace(/\\s+/g, ' ').trim()).join(' | '))
    .join('\\n'))()`),
)
await screenshot('shot-vulns.png')

// 6. 漏洞详情
await goto(`${BASE}/workspaces/vg_e2e/vulns/5`)
await sleep(1800)
report('漏洞详情文本', (await text()).trim().slice(0, 1400))
await screenshot('shot-vuln-detail.png')

// 7. 资产 / 服务 / 凭据
for (const [route, label] of [
  ['hosts', '资产'],
  ['services', '服务'],
  ['credentials', '凭据'],
  ['imports', '导入历史'],
  ['queue', '处理队列'],
  ['knowledge-base', '漏洞知识库'],
  ['templates', '漏洞模板'],
  ['runners', 'Runner'],
]) {
  await goto(`${BASE}/workspaces/vg_e2e/${route}`)
  await sleep(1500)
  report(`${label}页面文本`, (await text()).trim().slice(0, 700))
  await screenshot(`shot-${route}.png`)
}

// 8. 页面中是否残留英文
await goto(`${BASE}/workspaces/vg_e2e/vulns`)
await sleep(1500)
const english = await evaluate(`(() => {
  const bad = [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const pattern = new RegExp('^[A-Za-z][A-Za-z0-9 _./:-]*$');
  const allow = new RegExp('^(CVE|CWE|IP|HTTP|GET|POST|PUT|PATCH|DELETE|Netsparker|Faraday|VulnGuard|N/A|UTC|GMT|Tag)$', 'i');
  let node;
  while ((node = walk.nextNode())) {
    const value = (node.textContent || '').trim();
    if (!value) continue;
    if (pattern.test(value) && value.length > 2 && !allow.test(value)) {
      bad.push(value);
    }
  }
  return [...new Set(bad)].slice(0, 40);
})()`)
report('疑似未翻译的英文文本', english.length ? english.join(' | ') : '（无）')

console.log('\nDONE')
process.exit(0)
