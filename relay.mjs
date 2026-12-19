// One room per invitation. The adapter authenticates the host and owns the
// WebSocket listeners. All state changes here are synchronous.
const LAST_GUEST = 11
const MAX_FRAME = 60_000
// Allow 1500-byte ENet datagrams plus 26-byte end-to-end AES-256-GCM envelope.
const MAX_DATAGRAM = 1_536
const MAX_QUEUE = 4 * 1024 * 1024
const MESSAGES_PER_SECOND = 160
const now = () => globalThis.performance?.now?.() ?? Date.now()

// Token buckets allow a one-second burst, without saving unused quota.
function allow(peer, length) {
  const time = now()
  const elapsed = Math.max(0, Math.min(1, (time - peer.time) / 1000))
  peer.time = time
  const rate = peer.id === 0 ? 10_000_000 : 1_000_000
  peer.messages = Math.min(MESSAGES_PER_SECOND, peer.messages + elapsed * MESSAGES_PER_SECOND) - 1
  peer.bytes = Math.min(rate, peer.bytes + elapsed * rate) - length
  return peer.messages >= 0 && peer.bytes >= 0
}

function close(socket, code, reason) {
  try { socket.close(code, reason) } catch { /* Already closed or failed transport. */ }
}

export class Room {
  #slots = Array(LAST_GUEST + 1).fill(null)
  #peers = new Map()
  #next = 1

  get empty() { return this.#peers.size === 0 }

  canJoin(host) {
    if (host) return this.#slots[0] ? 409 : 101
    if (!this.#slots[0]) return 404
    return this.#peers.size > LAST_GUEST ? 429 : 101
  }

  attach(socket, host) {
    if (this.#peers.has(socket)) return 409
    const status = this.canJoin(host)
    if (status !== 101) {
      close(socket, 4006, 'Room unavailable')
      return status
    }
    // Rotate free ids to avoid reusing a recently disconnected slot if possible.
    let id = 0
    if (!host) {
      while (this.#slots[this.#next]) this.#next = this.#next % LAST_GUEST + 1
      id = this.#next
      this.#next = id % LAST_GUEST + 1
    }
    const peer = { id, socket, time: now(), messages: MESSAGES_PER_SECOND,
      bytes: host ? 10_000_000 : 1_000_000 }
    this.#slots[id] = peer
    this.#peers.set(socket, peer)
    if (!host && !this.#send(this.#slots[0], Uint8Array.of(1, id))) return 503
    return this.#send(peer, Uint8Array.of(0, id)) ? 101 : 503
  }

  receive(socket, bytes) {
    const peer = this.#peers.get(socket)
    if (!peer) return
    if (bytes instanceof ArrayBuffer) bytes = new Uint8Array(bytes)
    if (!(bytes instanceof Uint8Array) || bytes.length < 5 || bytes.length > MAX_FRAME || bytes[0] !== 3) {
      return this.#drop(peer, 4002, 'Invalid frame')
    }
    if (!allow(peer, bytes.length)) return this.#drop(peer, 4003, 'Rate limit')

    // Fully validate the batch before delivering even one record. A guest may
    // only send records with its own id, never a forged origin or a control.
    const sizes = peer.id === 0 ? new Uint32Array(LAST_GUEST + 1) : null
    for (let i = 1; i < bytes.length;) {
      const id = bytes[i]
      const length = (bytes[i + 1] << 8) | bytes[i + 2]
      if (id < 1 || id > LAST_GUEST || (peer.id !== 0 && id !== peer.id) ||
          length < 1 || length > MAX_DATAGRAM || i + 3 + length > bytes.length) {
        return this.#drop(peer, 4002, 'Invalid record')
      }
      if (sizes) sizes[id] += 3 + length
      i += 3 + length
    }
    if (peer.id !== 0) return this.#send(this.#slots[0], bytes)

    // One exact-sized frame per connected recipient. A record for a guest
    // already gone is stale and must not interrupt delivery to the others.
    const batches = new Array(LAST_GUEST + 1)
    for (let id = 1; id <= LAST_GUEST; ++id) {
      if (!sizes[id] || !this.#slots[id]) continue
      const frame = new Uint8Array(1 + sizes[id])
      frame[0] = 3
      batches[id] = { peer: this.#slots[id], frame, offset: 1 }
    }
    for (let i = 1; i < bytes.length;) {
      const batch = batches[bytes[i]]
      const end = i + 3 + ((bytes[i + 1] << 8) | bytes[i + 2])
      if (batch) {
        batch.frame.set(bytes.subarray(i, end), batch.offset)
        batch.offset += end - i
      }
      i = end
    }
    for (const batch of batches) {
      if (batch) this.#send(batch.peer, batch.frame)
    }
  }

  disconnect(socket) {
    const peer = this.#peers.get(socket)
    if (!peer) return
    this.#peers.delete(socket)
    this.#slots[peer.id] = null
    if (peer.id !== 0) {
      this.#send(this.#slots[0], Uint8Array.of(2, peer.id))
      return
    }
    const guests = [...this.#peers.keys()]
    this.#peers.clear()
    this.#slots.fill(null)
    for (const guest of guests) close(guest, 4001, 'Host disconnected')
  }

  #drop(peer, code, reason) {
    this.disconnect(peer.socket)
    close(peer.socket, code, reason)
  }

  #send(peer, bytes) {
    if (!peer || this.#slots[peer.id] !== peer) return false
    try {
      if ((peer.socket.bufferedAmount ?? 0) + bytes.length > MAX_QUEUE) {
        this.#drop(peer, 4004, 'Slow receiver')
        return false
      }
      peer.socket.send(bytes)
      return true
    } catch {
      this.#drop(peer, 4005, 'Transport failed')
      return false
    }
  }
}
