# Server Component

Planned for future implementation.

## Purpose
- Receive collector JSON from game clients
- Store HWID fingerprints server-side
- Track fingerprint changes over time
- Serve ban/allow decisions to game server

## Planned Stack
- Language: TBD (Rust, Go, or C++)
- Database: TBD
- Protocol: TBD (REST, gRPC, or custom binary)

## API Sketch
- `POST /hwid/submit` - Client submits fingerprint
- `GET /hwid/check/{hash}` - Server returns ban status
- `POST /hwid/ban` - Admin bans a fingerprint
- `GET /hwid/history/{hash}` - Admin views fingerprint change history
