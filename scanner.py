#!/usr/bin/env python3
"""Port-Scanner backward-compatible entrypoint.

Runs the modern asynchronous port scanner CLI.
"""

from port_scanner.cli import main

if __name__ == "__main__":
    main()
