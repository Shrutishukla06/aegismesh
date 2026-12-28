"""Allow ``python -m aegis_agent``."""

from aegis_agent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
