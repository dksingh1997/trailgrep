"""The API server: the app object, the socket adapter, the scheduler and the settings.

    from trailgrep.server import App, load_config, main

    app = App(load_config())             # Store, engine, Auth, routes, services
    response = app.handle(request)       # no socket needed
    main(["serve"])                      # bind TRAILGREP_LISTEN and run

See docs/spec/server.md.
"""

from .app import VERSION, App
from .config import Config, ConfigError, load_config
from .main import main
from .scheduler import Scheduler

__all__ = ["App", "Config", "ConfigError", "Scheduler", "VERSION", "load_config", "main"]
