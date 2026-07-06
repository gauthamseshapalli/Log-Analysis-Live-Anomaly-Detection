import asyncio
import csv
import json
import os
from collections import Counter

import websockets

# Configuration
LOG_PATH = os.path.join("Project_Files", "weblog.csv")
WS_HOST = "0.0.0.0"
WS_PORT = 8765


class LiveStats:
    def __init__(self):
        self.total = 0
        self.by_ip = Counter()
        self.by_status = Counter()
        self.by_endpoint = Counter()

    def add_record(self, rec):
        """Add a parsed record dict to the stats, normalizing field names."""
        self.total += 1

        if not isinstance(rec, dict):
            rec = {}

        # Normalize keys to lowercase for consistent lookup
        norm = {k.lower(): v for k, v in rec.items()}

        # common typo / name fixes
        if 'staus' in norm and 'status_code' not in norm:
            norm['status_code'] = norm['staus']
        if 'status' in norm and 'status_code' not in norm:
            norm['status_code'] = norm['status']
        if 'time' in norm and 'timestamp' not in norm:
            t = norm['time'].strip()
            norm['timestamp'] = t.strip('[]')

        # Parse URL field into method and endpoint when possible
        if 'url' in norm and 'endpoint' not in norm:
            u = norm.get('url') or ''
            parts = u.split(' ', 1)
            if len(parts) == 2:
                norm['method'] = parts[0]
                norm['endpoint'] = parts[1]
            else:
                norm['endpoint'] = u

        ip = norm.get('ip') or norm.get('source_ip') or 'unknown'
        status = norm.get('status_code') or norm.get('status') or 'unknown'
        endpoint = norm.get('endpoint') or norm.get('url') or 'unknown'

        self.by_ip[ip] += 1
        self.by_status[str(status)] += 1
        self.by_endpoint[endpoint] += 1

    def snapshot(self, top_n=10):
        return {
            "total": self.total,
            "top_ips": self.by_ip.most_common(top_n),
            "status_counts": self.by_status.most_common(),
            "top_endpoints": self.by_endpoint.most_common(top_n),
        }


async def tail_csv_and_broadcast(path, clients):
    stats = LiveStats()

    # Wait for file to exist
    while not os.path.exists(path):
        print(f"Waiting for log file: {path}")
        await asyncio.sleep(1)

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            # Empty file, wait for header
            headers = None

        # If header not present, attempt to read first non-empty line
        if headers is None:
            while headers is None:
                line = f.readline()
                if not line:
                    await asyncio.sleep(1)
                    continue
                headers = next(csv.reader([line]))

        # normalize headers to lowercase keys for consistent lookup
        headers = [h.strip().lower() for h in headers]

        # Move to end to watch new lines
        f.seek(0, os.SEEK_END)

        while True:
            line = f.readline()
            if not line:
                await asyncio.sleep(0.5)
                continue

            # Parse CSV line
            try:
                row = next(csv.reader([line]))
            except Exception:
                continue

            # Build a normalized record dict (handle rows with extra commas)
            rec = None
            if len(row) == len(headers):
                rec = {h: v for h, v in zip(headers, row)}
            elif len(row) > len(headers):
                # Heuristic: first field = ip, last = status, middle contains time and URL
                ip = row[0].strip()
                status = row[-1].strip()
                middle = [m.strip() for m in row[1:-1]]
                # Assume time is first of middle, URL is the rest
                time_field = middle[0] if middle else ""
                url_field = ",".join(middle[1:]) if len(middle) > 1 else (middle[0] if middle else "")
                # Map to header names if possible, else use defaults
                h0 = headers[0] if len(headers) > 0 else 'ip'
                h1 = headers[1] if len(headers) > 1 else 'time'
                h2 = headers[2] if len(headers) > 2 else 'url'
                h3 = headers[3] if len(headers) > 3 else 'status'
                rec = {h0: ip, h1: time_field, h2: url_field, h3: status}
            else:
                # Not enough fields; skip this line
                continue

            # normalize common misspellings to canonical keys
            if rec is not None:
                # if 'staus' present, copy to 'status' for downstream code
                if 'staus' in rec and 'status' not in rec:
                    rec['status'] = rec['staus']
                # normalize URL -> endpoint if needed
                if 'url' in rec and 'endpoint' not in rec:
                    rec['endpoint'] = rec['url']
            stats.add_record(rec)

            payload = {"type": "stats", "data": stats.snapshot()}

            if clients:
                message = json.dumps(payload)
                try:
                    await asyncio.gather(*[c.send(message) for c in clients])
                    print(f"Broadcasted stats to {len(clients)} client(s)")
                except Exception as e:
                    print(f"Error broadcasting to clients: {e}")


async def ws_handler(websocket, path, clients):
    # New client connected
    clients.add(websocket)
    print(f"Client connected: {websocket.remote_address}")
    try:
        # Send a simple welcome
        await websocket.send(json.dumps({"type": "hello", "msg": "connected to live log analyzer"}))
        async for _ in websocket:
            # Echo or ignore incoming messages
            pass
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        clients.remove(websocket)
        print(f"Client disconnected: {websocket.remote_address}")


async def main():
    clients = set()

    async def _handler(ws, path=None):
        # Accept either (ws, path) or just (ws,) depending on websockets version
        await ws_handler(ws, path, clients)

    server = await websockets.serve(_handler, WS_HOST, WS_PORT)
    print(f"WebSocket server listening on ws://{WS_HOST}:{WS_PORT}")

    tail_task = asyncio.create_task(tail_csv_and_broadcast(LOG_PATH, clients))

    await tail_task


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Shutting down live analyzer")
