#!/usr/bin/env python3
"""Start the local OAuth Playground; application logic lives in backend/."""
import os
from http.server import ThreadingHTTPServer

from backend.http.handler import PlaygroundHandler


def main():
    port = int(os.environ.get("PORT", "5177"))
    server = ThreadingHTTPServer(("127.0.0.1", port), PlaygroundHandler)
    print(f"OAuth Playground running at http://localhost:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
