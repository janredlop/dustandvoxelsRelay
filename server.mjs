import http from 'node:http'
import { WebSocketServer } from 'ws'
import { Room } from './relay.mjs'

const PORT = Number(process.env.PORT || 7860)
const HOST = process.env.HOST || '0.0.0.0'
const MAX_FRAME = 60_000
const SESSION_MS = 2 * 60 * 60 * 1000

const rooms = new Map()

function getOrCreateRoom(id) {
  let entry = rooms.get(id)
  if (!entry) {
    entry = { room: new Room(), timer: null, owner: null }
    rooms.set(id, entry)
  }
  return entry
}

function writeError(res, status) {
  res.writeHead(status, { 'cache-control': 'no-store' })
  res.end()
}

function rejectUpgrade(socket, status) {
  socket.write(`HTTP/1.1 ${status} Error\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n`)
  socket.destroy()
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1')
  if (req.method !== 'GET' || url.search) return writeError(res, 400)
  if (url.pathname === '/' || url.pathname === '/health') {
    const body = JSON.stringify({ service: 'dustvoxels-relay', version: 2 })
    res.writeHead(200, {
      'content-type': 'application/json',
      'cache-control': 'no-store'
    })
    res.end(body)
    return
  }
  if (url.pathname === '/v2/host' || url.pathname === '/v2/join') {
    return writeError(res, 426)
  }
  return writeError(res, 404)
})

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: MAX_FRAME
})

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1')
  if (req.method !== 'GET' || url.search) return rejectUpgrade(socket, 400)
  if (url.pathname !== '/v2/host' && url.pathname !== '/v2/join') return rejectUpgrade(socket, 404)
  if (req.headers.origin !== undefined) return rejectUpgrade(socket, 403)
  const id = req.headers['x-dv-room']
  if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id)) return rejectUpgrade(socket, 400)

  const host = url.pathname === '/v2/host'
  const entry = getOrCreateRoom(id)
  const status = entry.room.canJoin(host)
  if (status !== 101) {
    if (entry.room.empty) rooms.delete(id)
    return rejectUpgrade(socket, status)
  }

  wss.handleUpgrade(req, socket, head, ws => {
    const end = () => {
      entry.room.disconnect(ws)
      if (entry.owner === ws) {
        clearTimeout(entry.timer)
        entry.timer = null
        entry.owner = null
      }
      if (entry.room.empty) rooms.delete(id)
    }

    ws.on('message', (data, isBinary) => {
      if (!isBinary) {
        try { ws.close(4002, 'Invalid frame') } catch {}
        return
      }
      const bytes = Buffer.isBuffer(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : new Uint8Array(data)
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

server.listen(PORT, HOST, () => {
  console.log(`dustvoxels-relay listening on ${HOST}:${PORT}`)
})
