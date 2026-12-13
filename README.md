# Dust & Voxels Relay

Stateless WebSocket relay for Dust & Voxels DV2 rooms.

- `GET /health` -> `{"service":"dustvoxels-relay","version":2}`
- `GET /v2/host` / `GET /v2/join` -> WebSocket upgrade with `X-DV-Room`
