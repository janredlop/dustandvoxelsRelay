import crypto from 'node:crypto'
import http from 'node:http'
import { fileURLToPath } from 'node:url'
import { WebSocketServer } from 'ws'
import { Room } from './relay.mjs'

const MAX_FRAME = 60_000
const SESSION_MS = 2 * 60 * 60 * 1000
const HEARTBEAT_MS = 30_000
const TICKET_SKEW_SEC = 30
const TICKET_MAX_TTL_SEC = 300

const SECURITY_HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY'
}

function isLoopback(ip) {
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1'
}

function clientIp(req) {
  const xff = req.headers['x-forwarded-for']
  if (typeof xff === 'string' && xff.length > 0) {
    // Render appends the verified client IP; take the rightmost entry.
    const parts = xff.split(',').map(s => s.trim()).filter(Boolean)
    if (parts.length > 0) return parts[parts.length - 1]
  }
  return req.socket?.remoteAddress || 'unknown'
}

function verifyTicket(ticket, keyBytes, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof ticket !== 'string') return null
  const match = /^([0-9a-f]{64})\.([0-9]{10})\.([0-9a-f]{64})$/.exec(ticket)
  if (!match) return null
  const [, route, expRaw, sigHex] = match
  const exp = Number(expRaw)
  if (!Number.isSafeInteger(exp) || exp < nowSec - TICKET_SKEW_SEC || exp > nowSec + TICKET_MAX_TTL_SEC) {
    return null
  }
  const expected = crypto.createHmac('sha256', keyBytes).update(`${route}:${expRaw}`).digest()
  const actual = Buffer.from(sigHex, 'hex')
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    return null
  }
  return route
}

export function createRelayServer(options = {}) {
  const maxRooms = Number(options.maxRooms ?? process.env.MAX_ROOMS ?? 64)
  const maxSockets = Number(options.maxSockets ?? process.env.MAX_SOCKETS ?? 256)
  const maxPerIp = Number(options.maxPerIp ?? process.env.MAX_PER_IP ?? 24)
  const maxUpgradesPerMin = Number(options.maxUpgradesPerMin ?? process.env.MAX_UPGRADES_PER_MIN ?? 120)
  const rawSecret = options.signingSecret ?? process.env.RELAY_SIGNING_SECRET ?? ''
  if (rawSecret && !/^[0-9a-f]{64}$/.test(rawSecret)) {
    throw new Error('RELAY_SIGNING_SECRET must be 64 lowercase hex characters.')
  }
  const signingKey = rawSecret ? Buffer.from(rawSecret, 'hex') : null

  const rooms = new Map()
  const ipSockets = new Map()
  const ipUpgrades = new Map()
  let activeSockets = 0

  function allowUpgradeRate(ip) {
    if (isLoopback(ip)) return true
    const minute = Math.floor(Date.now() / 60_000)
    const state = ipUpgrades.get(ip)
    if (!state || state.minute !== minute) {
      if (ipUpgrades.size > 4096) ipUpgrades.clear()
      ipUpgrades.set(ip, { minute, count: 1 })
      return true
    }
    state.count += 1
    return state.count <= maxUpgradesPerMin
  }

  function writeError(res, status) {
    res.writeHead(status, SECURITY_HEADERS)
    res.end()
  }

  function rejectUpgrade(socket, status) {
    try {
      socket.write(
        `HTTP/1.1 ${status} Error\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n`
      )
    } catch {}
    socket.destroy()
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1')
    if (req.method !== 'GET' || url.search) return writeError(res, 400)
    if (url.pathname === '/' || url.pathname === '/health') {
      const body = JSON.stringify({ service: 'dustvoxels-relay', version: 2 })
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': 'application/json'
      })
      res.end(body)
      return
    }
    if (url.pathname === '/v2/host' || url.pathname === '/v2/join') {
      return writeError(res, 426)
    }
    return writeError(res, 404)
  })

  server.headersTimeout = 10_000
  server.requestTimeout = 15_000
  server.keepAliveTimeout = 10_000
  server.maxHeadersCount = 32

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_FRAME,
    perMessageDeflate: false
  })

  const heartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (ws._dvAlive === false) {
        try { ws.terminate() } catch {}
        continue
      }
      ws._dvAlive = false
      try { ws.ping() } catch {}
    }
  }, HEARTBEAT_MS)
  heartbeat.unref()

  server.on('close', () => {
    clearInterval(heartbeat)
    for (const entry of rooms.values()) {
      if (entry.timer) clearTimeout(entry.timer)
    }
    rooms.clear()
  })

  server.on('upgrade', (req, socket, head) => {
    const ip = clientIp(req)
    if (!allowUpgradeRate(ip)) return rejectUpgrade(socket, 429)

    const url = new URL(req.url || '/', 'http://127.0.0.1')
    if (req.method !== 'GET' || url.search) return rejectUpgrade(socket, 400)
    if (url.pathname !== '/v2/host' && url.pathname !== '/v2/join') return rejectUpgrade(socket, 404)
    if (req.headers.origin !== undefined) return rejectUpgrade(socket, 403)
    const id = req.headers['x-dv-room']
    if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id)) return rejectUpgrade(socket, 400)

    let roomKey = id
    if (signingKey) {
      const route = verifyTicket(req.headers['x-dv-ticket'], signingKey)
      if (!route) return rejectUpgrade(socket, 401)
      roomKey = `${route}:${id}`
    }

    if (activeSockets >= maxSockets) return rejectUpgrade(socket, 503)
    if (!isLoopback(ip) && (ipSockets.get(ip) || 0) >= maxPerIp) return rejectUpgrade(socket, 429)

    const host = url.pathname === '/v2/host'
    let entry = rooms.get(roomKey)
    if (!entry) {
      if (!host) return rejectUpgrade(socket, 404)
      if (rooms.size >= maxRooms) return rejectUpgrade(socket, 503)
      entry = { room: new Room(), timer: null, owner: null }
      rooms.set(roomKey, entry)
    }

    const status = entry.room.canJoin(host)
    if (status !== 101) {
      if (entry.room.empty) rooms.delete(roomKey)
      return rejectUpgrade(socket, status)
    }

    wss.handleUpgrade(req, socket, head, ws => {
      activeSockets += 1
      if (!isLoopback(ip)) ipSockets.set(ip, (ipSockets.get(ip) || 0) + 1)
      ws._dvAlive = true
      ws.on('pong', () => { ws._dvAlive = true })

      let released = false
      const end = () => {
        if (released) return
        released = true
        activeSockets = Math.max(0, activeSockets - 1)
        if (!isLoopback(ip)) {
          const left = (ipSockets.get(ip) || 1) - 1
          if (left <= 0) ipSockets.delete(ip)
          else ipSockets.set(ip, left)
        }
        entry.room.disconnect(ws)
        if (entry.owner === ws) {
          clearTimeout(entry.timer)
          entry.timer = null
          entry.owner = null
        }
        if (entry.room.empty) rooms.delete(roomKey)
      }

      ws.on('message', (data, isBinary) => {
        ws._dvAlive = true
        if (!isBinary) {
          try { ws.close(4002, 'Invalid frame') } catch {}
          return
        }
        const bytes = Buffer.isBuffer(data)
          ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
          : new Uint8Array(data)
        entry.room.receive(ws, bytes)
      })
      ws.on('close', end)
      ws.on('error', end)

      if (entry.room.attach(ws, host) !== 101) {
        end()
        return
      }
      if (host) {
        entry.owner = ws
        entry.timer = setTimeout(() => {
          end()
          try { ws.close(4007, 'Session expired') } catch {}
        }, SESSION_MS)
      }
    })
  })

  return { server, wss }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const PORT = Number(process.env.PORT || 7860)
  const HOST = process.env.HOST || '0.0.0.0'
  const { server } = createRelayServer()
  server.listen(PORT, HOST, () => {
    console.log(`dustvoxels-relay listening on ${HOST}:${PORT} (auth=${process.env.RELAY_SIGNING_SECRET ? 'hmac' : 'open'})`)
  })
}
